import type { VaultRef } from "./envfile";

export type VaultConfig = { addr: string; jwtMount: string; jwtRole: string; getSubjectJwt: () => Promise<string>; namespace?: string };

/** The Verify user id inside a JWT; it is also the entity alias name Vault templates policies on. */
export function subjectOf(jwt: string): string {
  let payload: { sub?: string };
  try { payload = JSON.parse(Buffer.from(jwt.split(".")[1] ?? "", "base64url").toString("utf8")); }
  catch { throw new Error("VERIFY access token is not a JWT"); }
  if (!payload.sub) throw new Error("VERIFY access token has no sub claim");
  return payload.sub;
}

/** True when the JWT carries a numeric exp that has passed. No exp or an unparseable payload counts as not expired. */
export function isExpired(jwt: string): boolean {
  try {
    const { exp } = JSON.parse(Buffer.from(jwt.split(".")[1] ?? "", "base64url").toString("utf8"));
    return typeof exp === "number" && exp * 1000 <= Date.now();
  } catch { return false; }
}

/** The next step for the failures an agent hits most, appended to the raw Vault error. */
export function hintFor(status: number, path: string, detail: string): string {
  if (status === 503 && /sealed/i.test(detail)) return " Vault is sealed. Ask the user to unseal it; never ask for or read an unseal key yourself.";
  if (path.startsWith("auth/") || path.startsWith("sys/")) return "";
  if (status === 404) return " Nothing is stored at this path. Do not guess another path: ask the user for the reference line (NAME=vault+kv2://...) of the secret, never its value. Secrets saved with the VS Code 'Store a secret in Vault' command live under secret/dev/users/<user id>/<NAME> with field 'value'.";
  if (status === 403) return " The signed-in user's Vault policy does not allow this path.";
  return "";
}

/**
 * Minimal Vault HTTP client. Authenticates by presenting the developer's IBM Verify JWT to a
 * standard `jwt` auth mount (auth/<jwtMount>/login), which yields a per-developer Vault token
 * whose policies are templated on the entity alias (the Verify `sub`).
 *
 * ponytail: developer token only. Agent identity (RFC 8693 actor token + RAR through Vault's
 * OAuth resource server, the Path Y chain) is the next plan; swap login() for the exchange there.
 */
export class VaultClient {
  private token: string | undefined;
  private readonly leases: string[] = [];

  constructor(private readonly cfg: VaultConfig) {}

  private async api(method: "GET" | "POST" | "PUT" | "DELETE", path: string, body?: unknown): Promise<any> {
    const addr = this.cfg.addr.replace(/\/$/, "");
    let res: Response;
    try {
      res = await fetch(`${addr}/v1/${path}`, {
        method,
        headers: {
          ...(this.token ? { "x-vault-token": this.token } : {}),
          ...(this.cfg.namespace ? { "x-vault-namespace": this.cfg.namespace } : {}),
          "content-type": "application/json",
        },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(15_000),
      });
    } catch (e) {
      throw new Error(`Vault is not reachable at ${addr} (${(e as Error).message}). It is not running, or VAULT_ADDR is wrong. Ask the user to start Vault, then retry.`);
    }
    const text = await res.text();
    let json: any = {};
    try { json = text ? JSON.parse(text) : {}; }
    catch { json = { errors: [`non-JSON body (proxy or gateway error page?): ${text.slice(0, 200)}`] }; }
    if (!res.ok) {
      const detail = (json.errors ?? [text.slice(0, 200)]).join("; ");
      // The "-> <status>" prefix is matched by withRelogin; keep it.
      throw new Error(`Vault ${method} ${path} -> ${res.status}: ${detail}${hintFor(res.status, path, detail)}`);
    }
    return json;
  }

  async login(): Promise<void> {
    const r = await this.api("POST", `auth/${this.cfg.jwtMount}/login`, { role: this.cfg.jwtRole, jwt: await this.cfg.getSubjectJwt() });
    this.token = r.auth?.client_token;
    if (!this.token) throw new Error("Vault login returned no client_token");
  }

  // ponytail: a token revoked at Verify still logs in here until it expires. Vault's jwt auth
  // checks signature and exp only, so re-login on a 403 gets a fresh Vault token from the same
  // possibly-revoked Verify JWT; it does not re-check revocation with Verify.
  private async withRelogin<T>(fn: () => Promise<T>): Promise<T> {
    try {
      return await fn();
    } catch (e) {
      if (!(e instanceof Error) || !e.message.includes("-> 403")) throw e;
      await this.login();
      return fn();
    }
  }

  async read(ref: VaultRef): Promise<string> {
    if (!this.token) await this.login();
    const apiPath = ref.kind === "kv2" ? `${ref.mount}/data/${ref.path}` : `${ref.mount}/${ref.path}`;
    const r = await this.withRelogin(() => this.api("GET", apiPath));
    if (ref.kind === "dyn" && r.lease_id) this.leases.push(r.lease_id);
    const data = ref.kind === "kv2" ? r.data?.data : r.data;
    const v = data?.[ref.field];
    if (v === undefined || v === null) throw new Error(`${ref.mount}/${ref.path} has no field '${ref.field}'`);
    return String(v);
  }

  /** Writes secret/dev/users/<sub>/<name> and returns the reference to put in .env.vault. */
  async putUserSecret(name: string, value: string): Promise<string> {
    if (!this.token) await this.login();
    const path = `dev/users/${subjectOf(await this.cfg.getSubjectJwt())}/${name}`;
    await this.withRelogin(() => this.api("POST", `secret/data/${path}`, { data: { value } }));
    return `vault+kv2://secret/${path}#value`;
  }

  private async userDir(): Promise<string> {
    if (!this.token) await this.login();
    return `dev/users/${subjectOf(await this.cfg.getSubjectJwt())}`;
  }

  async listUserSecrets(): Promise<string[]> {
    const dir = await this.userDir();
    try {
      return (await this.withRelogin(() => this.api("GET", `secret/metadata/${dir}?list=true`))).data.keys;
    } catch (e) {
      if ((e as Error).message.includes("-> 404")) return [];   // Vault's answer for an empty folder
      throw e;
    }
  }

  async userSecretInfo(name: string): Promise<{ ref: string; version: number; updated: string }> {
    const path = `${await this.userDir()}/${name}`;
    try {
      const { data } = await this.withRelogin(() => this.api("GET", `secret/metadata/${path}`));
      return { ref: `vault+kv2://secret/${path}#value`, version: data.current_version, updated: data.updated_time };
    } catch (e) {
      if ((e as Error).message.includes("-> 404")) throw new Error(`Nothing is stored under the name ${name}.`);
      throw e;
    }
  }

  /** Removes every version and the metadata. */
  async deleteUserSecret(name: string): Promise<void> {
    const path = `${await this.userDir()}/${name}`;
    await this.withRelogin(() => this.api("DELETE", `secret/metadata/${path}`));
  }

  /** Revokes every dynamic lease this client created. Best effort; TTL is the backstop. */
  async revokeLeases(): Promise<void> {
    for (const id of this.leases.splice(0)) {
      await this.api("PUT", "sys/leases/revoke", { lease_id: id }).catch(() => undefined);
    }
  }
}
