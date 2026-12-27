import { existsSync, readFileSync, writeFileSync, copyFileSync, mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { execFileSync } from "node:child_process";
import { TokenSource, openBrowser as defaultOpenBrowser } from "./auth";
import { issuerFromEnv } from "./discovery";
import { VaultClient } from "./vault";
import { redact } from "./redact";

export type ServerEntry = { command: string; args: string[]; env: Record<string, string> };
export type ClientTarget = { name: string; file: string; present: boolean };

const CMDS = ["setup", "signin", "signout", "put", "get", "rm", "list"] as const;
type Cmd = (typeof CMDS)[number];

export function parseArgs(argv: string[]): { cmd: Cmd | undefined; flags: Record<string, string>; name?: string; extra?: true } {
  const cmd = CMDS.find((c) => c === argv[0]);
  const flags: Record<string, string> = {};
  let name: string | undefined;
  let extra = false;
  const rest = cmd ? argv.slice(1) : argv;
  for (let i = 0; i < rest.length; i += 1) {
    const a = rest[i];
    if (!a.startsWith("--")) { if (cmd && name !== undefined) extra = true; if (cmd) name ??= a; continue; }
    if (a === "--dialog") { flags.dialog = "1"; continue; }
    const eq = a.indexOf("=");
    if (eq > 0) flags[a.slice(2, eq)] = a.slice(eq + 1);
    else { flags[a.slice(2)] = rest[i + 1] ?? ""; i += 1; }
  }
  if (flags["login-token"] && flags["login-token"] !== "access" && flags["login-token"] !== "id") throw new Error("--login-token must be access or id");
  return { cmd, flags, ...(name === undefined ? {} : { name }), ...(extra ? { extra: true as const } : {}) };
}

/** Same rule as the VS Code "Store a secret" command: the name becomes an env var name. */
export function validName(name: string): boolean {
  return /^[A-Za-z_][A-Za-z0-9_]*$/.test(name);
}

/** The new .env.vault body with `line` appended, or undefined when its variable is already defined. */
export function withEnvLine(existing: string, line: string): string | undefined {
  const prefix = line.slice(0, line.indexOf("=") + 1);
  if (existing.split("\n").some((l) => l.startsWith(prefix))) return undefined;
  return `${existing}${existing && !existing.endsWith("\n") ? "\n" : ""}${line}\n`;
}

/** Merge our entry into an mcpServers file body. Other servers are preserved; ours is replaced. */
export function mergeServerEntry(existing: string | undefined, name: string, entry: ServerEntry): string {
  let doc: { mcpServers?: Record<string, unknown> } = {};
  if (existing && existing.trim()) {
    try { doc = JSON.parse(existing); } catch { throw new Error("existing config is not valid JSON; fix it by hand first"); }
  }
  doc.mcpServers = { ...(doc.mcpServers ?? {}), [name]: entry };
  return JSON.stringify(doc, null, 2) + "\n";
}

export function detectClients(home: string, hasClaudeCli: boolean): ClientTarget[] {
  const t = (name: string, file: string, present: boolean): ClientTarget => ({ name, file, present });
  return [
    t("bob", join(home, ".bob", "settings", "mcp.json"), existsSync(join(home, ".bob"))),
    t("claude-code", join(home, ".claude.json"), hasClaudeCli || existsSync(join(home, ".claude.json"))),
    t("cursor", join(home, ".cursor", "mcp.json"), existsSync(join(home, ".cursor"))),
    t("windsurf", join(home, ".codeium", "windsurf", "mcp_config.json"), existsSync(join(home, ".codeium", "windsurf"))),
  ];
}

function hasCli(name: string): boolean {
  try { execFileSync("/bin/sh", ["-c", `command -v ${name}`], { stdio: "ignore" }); return true; } catch { return false; }
}

function entryFromFlags(flags: Record<string, string>, brokerPath: string): ServerEntry {
  const env: Record<string, string> = { VAULT_ADDR: flags["vault-addr"]! };
  if (flags.issuer) env.OIDC_ISSUER = flags.issuer;
  if (flags["client-id"]) env.OIDC_CLIENT_ID = flags["client-id"];
  if (flags["login-token"]) env.OIDC_LOGIN_TOKEN = flags["login-token"];
  if (flags.scopes) env.OIDC_SCOPES = flags.scopes;
  if (flags["vault-mount"]) env.VAULT_JWT_MOUNT = flags["vault-mount"];
  if (flags["vault-namespace"]) env.VAULT_NAMESPACE = flags["vault-namespace"];
  if (flags.workspace) env.WORKSPACE_ROOT = resolve(flags.workspace);
  return { command: "node", args: [brokerPath], env };
}

/** `node broker.js setup [--vault-addr ...] [--issuer ...] [--client-id ...] [--login-token access|id] [--scopes "..."] [--vault-mount ...]` */
async function setup(flags: Record<string, string>): Promise<number> {
  if (!flags["vault-addr"]) { console.log("setup needs --vault-addr <url> (for example https://vault.example.com)"); return 1; }
  if (!flags.issuer) { console.log("setup needs --issuer <url> (for example https://<tenant>/oauth2 for IBM Verify)"); return 1; }
  if (!flags["client-id"]) { console.log("setup needs --client-id <id> (the public PKCE app's OIDC client id)"); return 1; }
  const home = process.env.HOME ?? "";
  const brokerPath = resolve(process.argv[1]);
  const entry = entryFromFlags(flags, brokerPath);
  const claudeCli = hasCli("claude");
  const targets = detectClients(home, claudeCli).filter((t) => t.present);
  if (targets.length === 0) { console.log("No supported client found (Bob, Claude Code, Cursor, Windsurf). Nothing written."); return 1; }
  for (const t of targets) {
    if (t.name === "claude-code" && claudeCli) {
      const envArgs = Object.entries(entry.env).flatMap(([k, v]) => ["-e", `${k}=${v}`]);
      if (existsSync(t.file)) { copyFileSync(t.file, `${t.file}.bak-${Date.now()}`); console.log(`claude-code: backed up ${t.file}`); }
      try { execFileSync("claude", ["mcp", "remove", "--scope", "user", "vault-dev-broker"], { stdio: "ignore" }); } catch { /* not present yet */ }
      execFileSync("claude", ["mcp", "add", "--scope", "user", "vault-dev-broker", ...envArgs, "--", entry.command, ...entry.args], { stdio: "inherit" });
      console.log(`claude-code: registered via claude mcp add (user scope)`);
      console.log(`  env: ${JSON.stringify(entry.env)}`);
      continue;
    }
    const existing = existsSync(t.file) ? readFileSync(t.file, "utf8") : undefined;
    const merged = mergeServerEntry(existing, "vault-dev-broker", entry);
    mkdirSync(dirname(t.file), { recursive: true });
    if (existing !== undefined) copyFileSync(t.file, `${t.file}.bak-${Date.now()}`);
    writeFileSync(t.file, merged);
    console.log(`${t.name}: wrote ${t.file}${existing !== undefined ? " (backup kept)" : ""}`);
    console.log(`  env: ${JSON.stringify(entry.env)}`);
  }
  console.log("\nNext: restart the client, then ask it to call vault_signin (or run: node broker.js signin now).");
  return 0;
}

/** TokenSource from flags or env; undefined when the issuer or client id is missing. */
function tokenSource(flags: Record<string, string>): { issuer: string; ts: TokenSource } | undefined {
  let issuer: string | undefined;
  try { issuer = flags.issuer ? flags.issuer.replace(/\/$/, "") : issuerFromEnv(); } catch { /* reported by the caller */ }
  const clientId = flags["client-id"] ?? process.env.OIDC_CLIENT_ID ?? process.env.VERIFY_CLIENT_ID;
  if (!issuer || !clientId) return undefined;
  const ts = new TokenSource({
    issuer,
    clientId,
    redirectHost: process.env.OIDC_REDIRECT_HOST ?? process.env.VERIFY_REDIRECT_HOST ?? "127.0.0.1",
    port: Number(process.env.OIDC_REDIRECT_PORT ?? process.env.VERIFY_REDIRECT_PORT ?? 41837),
    scopes: (flags.scopes ?? process.env.OIDC_SCOPES ?? "openid email profile").split(/\s+/).filter(Boolean),
    loginToken: (flags["login-token"] ?? process.env.OIDC_LOGIN_TOKEN) === "id" ? "id" : "access",
    openBrowser: (url) => { console.log(`Open this URL if no browser appeared: ${url}`); defaultOpenBrowser(url); },
  });
  return { issuer, ts };
}

/** `node broker.js signin` with the same flags: browser sign-in from a terminal so the first IDE use is silent. */
async function signin(flags: Record<string, string>): Promise<number> {
  const t = tokenSource(flags);
  if (!t) {
    console.log("signin needs --issuer <url> and --client-id <id> (or OIDC_ISSUER / OIDC_CLIENT_ID)");
    return 1;
  }
  const { issuer, ts } = t;
  if (await ts.currentLoginToken()) { console.log(`Already signed in to ${issuer} (refresh token in the keychain).`); return 0; }
  await ts.signInInteractive();
  console.log(`Signed in to ${issuer}.${process.platform === "darwin" ? " The refresh token is in the keychain if the provider issued one (Okta needs the offline_access scope)." : " Nothing is persisted on this platform; sign in again after each broker start."}`);
  return 0;
}

async function signout(flags: Record<string, string>): Promise<number> {
  const t = tokenSource(flags);
  if (!t) { console.log("signout needs --issuer <url> and --client-id <id> (or OIDC_ISSUER / OIDC_CLIENT_ID)"); return 1; }
  await t.ts.signOut();
  console.log("Signed out. The refresh token is revoked and removed from the keychain. A broker that is already running keeps its access token until it expires (about an hour).");
  return 0;
}

/** Reads one line from the terminal in raw mode; hidden means nothing is echoed. */
function readLine(prompt: string, hidden = false): Promise<string> {
  const { stdin, stdout } = process;
  return new Promise((done, fail) => {
    let buf = "";
    let over: Error | undefined;        // set once the line has ended
    let finished = false;
    let quiet: NodeJS.Timeout | undefined;
    const finish = (err?: Error) => {
      // A paste arrives in chunks: keep reading until it is quiet, so the rest never reaches the shell.
      if (!finished) { finished = true; over = err; }
      clearTimeout(quiet);
      quiet = setTimeout(() => end(over), 200);
    };
    const end = (err?: Error) => {
      stdin.off("data", onData);
      stdin.setRawMode(false);
      stdin.pause();
      stdout.write("\n");
      if (err) fail(err); else done(buf);
    };
    const onData = (chunk: string) => {
      const multi = new Error("Multi-line input is not supported here. Nothing stored.");
      if (finished) { if (/[^\r\n]/.test(chunk)) over = multi; return finish(); }
      if (chunk.startsWith("\x1b")) return;   // arrow and function keys
      const chars = [...chunk];
      for (const [i, c] of chars.entries()) {
        if (c === "\x03") { clearTimeout(quiet); return end(new Error("cancelled")); }
        // shortcut: single-line values only in the terminal, use `put --dialog` or add a --file flag for a PEM or JSON key
        if (c === "\r" || c === "\n") return finish(/[^\r\n]/.test(chars.slice(i).join("")) ? multi : undefined);
        if (c === "\x7f" || c === "\b") {
          if (buf && !hidden) stdout.write("\b \b");
          buf = [...buf].slice(0, -1).join("");
        } else if (c >= " " || c === "\t") {
          buf += c;
          if (!hidden) stdout.write(c);
        }
      }
    };
    stdin.setRawMode(true);   // before the prompt, so early typing is never echoed
    stdin.setEncoding("utf8");
    stdin.on("data", onData);
    stdin.resume();
    stdout.write(prompt);
  });
}

/** macOS dialog box, so a value is typed outside any terminal or chat. Returns undefined on Cancel. */
function dialog(prompt: string, hidden: boolean): string | undefined {
  const script = `on run argv
return text returned of (display dialog (item 1 of argv) default answer "" with title "Vault broker"${hidden ? " with hidden answer" : ""})
end run`;
  try { return execFileSync("osascript", ["-e", script, "--", prompt], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).replace(/\n$/, ""); }
  catch { return undefined; }
}

function notice(text: string): void {
  try { execFileSync("osascript", ["-e", 'on run argv\ndisplay dialog (item 1 of argv) with title "Vault broker" buttons {"OK"} default button 1 giving up after 20\nend run', "--", text], { stdio: "ignore" }); } catch { /* printed too */ }
}

/** `put|get|rm|list`: the signed-in person's own secrets under dev/users/<sub>/. Never prints a value. */
async function secrets(cmd: "put" | "get" | "rm" | "list", flags: Record<string, string>, name: string | undefined, isTTY: boolean, extra = false): Promise<number> {
  if (extra) { console.log(`${cmd} takes one name and nothing else. Never put a value on the command line: if you just did, it is in your shell history, so rotate it.`); return 1; }
  const boxes = cmd === "put" && !!flags.dialog && process.platform === "darwin";
  const say = (text: string) => { console.log(text); if (boxes) notice(text); };
  if ((cmd === "put" || cmd === "rm") && !isTTY && !boxes) { console.log(`${cmd} needs a terminal: run it yourself. Agents use the vault_run tool and never handle a value.`); return 1; }
  if ((cmd === "get" || cmd === "rm") && !name) { console.log(`${cmd} needs a secret name: ${cmd} NAME`); return 1; }
  const badName = "Secret names are letters, digits and _ only, not starting with a digit.";
  if (name !== undefined && !validName(name)) { console.log(badName); return 1; }   // also keeps ../ out of the Vault path
  const t = tokenSource(flags);
  const addr = flags["vault-addr"] ?? process.env.VAULT_ADDR;
  if (!t || !addr) { console.log(`${cmd} needs --issuer, --client-id and --vault-addr (or OIDC_ISSUER, OIDC_CLIENT_ID, VAULT_ADDR)`); return 1; }
  let value = "";
  try {
    if (!(await t.ts.currentLoginToken())) await t.ts.signInInteractive();
    const vault = new VaultClient({
      addr,
      jwtMount: flags["vault-mount"] ?? process.env.VAULT_JWT_MOUNT ?? "verify-dev",
      jwtRole: process.env.VAULT_JWT_ROLE ?? "developer",
      namespace: flags["vault-namespace"] || process.env.VAULT_NAMESPACE || undefined,
      getSubjectJwt: async () => {
        const jwt = await t.ts.currentLoginToken();
        if (!jwt) throw new Error("Not signed in. Run signin first.");
        return jwt;
      },
    });
    if (cmd === "list") {
      console.log((await vault.listUserSecrets()).join("\n") || "(none)");
    } else if (cmd === "get") {
      const info = await vault.userSecretInfo(name!);
      console.log(`name: ${name}\nversion: ${info.version}\nupdated: ${info.updated}\n${name!.toUpperCase()}=${info.ref}`);
    } else if (cmd === "rm") {
      await vault.userSecretInfo(name!);   // Vault answers "deleted" for a name that was never there
      if ((await readLine(`Type ${name} again to delete every version: `)) !== name) { console.log("Cancelled. Nothing deleted."); return 1; }
      await vault.deleteUserSecret(name!);
      console.log(`Deleted ${name}. Remove the ${name!.toUpperCase()}= line from .env.vault.`);
    } else {
      const ask = (prompt: string, hidden: boolean) => (boxes ? Promise.resolve(dialog(prompt, hidden)) : readLine(`${prompt}: `, hidden));
      const key = name ?? (await ask("Secret name (stored under your personal Vault path)", false));
      if (key === undefined) { console.log("Cancelled. Nothing stored."); return 1; }
      if (!validName(key)) { say(badName); return 1; }
      const typed = await ask(`Value for ${key}. It goes to Vault and is never shown to the agent`, true);
      if (!typed) { say(typed === undefined ? "Cancelled. Nothing stored." : "Empty value. Nothing stored."); return 1; }
      value = typed;
      const line = `${key.toUpperCase()}=${await vault.putUserSecret(key, value)}`;
      let copied = false;
      // shortcut: clipboard on macOS only, add xclip/clip.exe when someone runs this elsewhere
      if (process.platform === "darwin") try { execFileSync("pbcopy", { input: line }); copied = true; } catch { /* the line is printed below */ }
      let file = "";
      if (existsSync(".env.vault")) {
        const body = readFileSync(".env.vault", "utf8");
        const next = withEnvLine(body, line);
        if (next !== undefined) { writeFileSync(".env.vault", next); file = "\nAdded it to .env.vault in this folder."; }
        else if (!body.split("\n").includes(line)) file = `\n${key.toUpperCase()} is already set to something else in .env.vault. Replace that line with the one above, or commands keep using the old value.`;
      }
      say(`Stored in Vault.${copied ? " A .env.vault line was copied to the clipboard:" : " The .env.vault line:"}\n${line}${file}`);
    }
    return 0;
  } catch (e) {
    say(redact((e as Error).message, [value]));   // an error page could echo the request body
    return 1;
  }
}

export async function runCli(argv: string[], isTTY = !!process.stdin.isTTY): Promise<number> {
  const { cmd, flags, name, extra } = parseArgs(argv);
  if (cmd === "setup") return setup(flags);
  if (cmd === "signin") return signin(flags);
  if (cmd === "signout") return signout(flags);
  if (cmd) return secrets(cmd, flags, name, isTTY, extra);
  return -1;   // not a CLI invocation: start the MCP server
}
