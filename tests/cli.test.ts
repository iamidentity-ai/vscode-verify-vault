import { test } from "node:test";
import assert from "node:assert/strict";
import { mergeServerEntry, parseArgs, detectClients, runCli, validName, withEnvLine } from "../src/broker/cli";

const entry = { command: "node", args: ["/abs/broker.js"], env: { VAULT_ADDR: "https://v.example" } };

test("mergeServerEntry creates the file shape when nothing exists", () => {
  const out = JSON.parse(mergeServerEntry(undefined, "vault-dev-broker", entry));
  assert.deepEqual(out, { mcpServers: { "vault-dev-broker": entry } });
});

test("mergeServerEntry preserves other servers and replaces ours", () => {
  const existing = JSON.stringify({ mcpServers: { puppeteer: { command: "npx", args: ["-y", "x"] }, "vault-dev-broker": { command: "old" } } });
  const out = JSON.parse(mergeServerEntry(existing, "vault-dev-broker", entry));
  assert.deepEqual(Object.keys(out.mcpServers).sort(), ["puppeteer", "vault-dev-broker"]);
  assert.deepEqual(out.mcpServers["vault-dev-broker"], entry);
  assert.equal(out.mcpServers.puppeteer.command, "npx");
});

test("mergeServerEntry refuses invalid JSON rather than clobbering it", () => {
  assert.throws(() => mergeServerEntry("{ not json", "x", entry), /not valid JSON/);
});

test("parseArgs reads the subcommand and --flag=value / --flag value forms", () => {
  assert.deepEqual(parseArgs(["setup", "--vault-addr=https://v.example", "--issuer", "https://i.example"]), { cmd: "setup", flags: { "vault-addr": "https://v.example", issuer: "https://i.example" } });
  assert.deepEqual(parseArgs([]), { cmd: undefined, flags: {} });
});

test("setup without --issuer returns 1", async () => {
  assert.equal(await runCli(["setup", "--vault-addr", "https://v.example"]), 1);
});

test("detectClients reports the four known clients with presence", () => {
  const targets = detectClients("/home/u", false);
  assert.deepEqual(targets.map((t) => t.name), ["bob", "claude-code", "cursor", "windsurf"]);
  assert.equal(targets[0].file, "/home/u/.bob/settings/mcp.json");
  assert.equal(targets.every((t) => t.present === false), true);
});

test("parseArgs returns the secret name for the secret subcommands", () => {
  assert.deepEqual(parseArgs(["put", "FOO", "--vault-addr", "x"]), { cmd: "put", flags: { "vault-addr": "x" }, name: "FOO" });
  assert.equal(parseArgs(["list"]).name, undefined);
});

test("validName follows the env var rule", () => {
  assert.equal(validName("API_KEY"), true);
  for (const bad of ["1x", "a-b", "", "../x"]) assert.equal(validName(bad), false);
});

test("withEnvLine appends once and keeps newlines right", () => {
  const line = "FOO=vault+kv2://secret/dev/users/u1/FOO#value";
  assert.equal(withEnvLine("A=1", line), `A=1\n${line}\n`);
  assert.equal(withEnvLine("A=1\n", line), `A=1\n${line}\n`);
  assert.equal(withEnvLine("A=1\nFOO=x\n", line), undefined);
});

test("put and rm refuse without a terminal", async () => {
  assert.equal(await runCli(["put", "FOO"], false), 1);
  assert.equal(await runCli(["rm", "FOO"], false), 1);
});

test("a second bare word is refused, so a value never rides on the command line", async () => {
  assert.equal(parseArgs(["put", "API_KEY", "oops"]).extra, true);
  assert.equal(parseArgs(["put", "API_KEY", "--dialog"]).extra, undefined);
  assert.equal(parseArgs(["put", "--dialog"]).flags.dialog, "1");
  assert.equal(await runCli(["put", "API_KEY", "oops"], true), 1);
});
