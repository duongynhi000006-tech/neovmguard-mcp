// NeoVMGuard-MCP v1.0.0 Comprehensive Node Test Suite (17 Tests).
// Includes PureWebResponse globalThis.Buffer = undefined Workers isolation test,
// 15-key paid-GPU firewall, upfront --out-json firewall, and active pre-import tamper probes.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import * as neoCrypto from "../lib/neovm_crypto.mjs";
import * as neoEngine from "../lib/neovm_engine.mjs";
import * as fixtures from "../lib/neovm_fixtures.mjs";
import { verifyStageIntegrity } from "../lib/neovm_stage_integrity.mjs";
import { onRequest as healthOnRequest } from "../functions/health.js";
import { onRequest as mcpOnRequest } from "../functions/mcp.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STAGE_ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(STAGE_ROOT, "bin", "neovmguard_cli.mjs");
const PDF_BUILDER = path.join(STAGE_ROOT, "tools", "build_proposal_pdf.mjs");

function runCli(args, extraEnv = {}, cliPath = CLI_PATH) {
  const env = { ...process.env, ...extraEnv };
  return spawnSync(process.execPath, [cliPath, ...args], {
    cwd: STAGE_ROOT,
    env,
    encoding: "utf8"
  });
}

test("01. FIPS 180-4 SHA-256 & ISO RIPEMD-160 match official vectors and node:crypto", () => {
  for (const vec of fixtures.RIPEMD160_OFFICIAL_VECTORS) {
    assert.equal(neoCrypto.ripemd160Hex(vec.input), vec.expected);
    const nodeSha = crypto.createHash("sha256").update(vec.input, "utf8").digest("hex");
    assert.equal(neoCrypto.sha256Hex(vec.input), nodeSha);
  }
  assert.equal(neoCrypto.computeInteropHashHex("System.Crypto.CheckSig"), "56e7b327");
  assert.equal(neoCrypto.computeInteropHashHex("System.Runtime.CheckWitness"), "f827ec8c");
  assert.equal(neoCrypto.computeInteropHashHex("System.Contract.Call"), "627d5b52");
});

test("02. Neo N3 Base58Check (0x35) address encode/decode and tamper rejection", () => {
  const decoded = neoCrypto.decodeNeoAddress(fixtures.SYNTH_NEO_N3_ADDRESS);
  assert.equal(decoded.valid, true);
  assert.equal(decoded.version, 0x35);
  assert.equal(decoded.checksum_valid, true);
  assert.equal(decoded.script_hash_uint160, fixtures.SYNTH_ACCOUNT_UINT160);
  assert.ok(fixtures.SYNTH_NEO_N3_ADDRESS.startsWith("N"));

  const tampered = fixtures.SYNTH_NEO_N3_ADDRESS.slice(0, -1) + (fixtures.SYNTH_NEO_N3_ADDRESS.endsWith("A") ? "B" : "A");
  const bad = neoCrypto.decodeNeoAddress(tampered);
  assert.equal(bad.valid, false);
  assert.equal(bad.checksum_valid, false);

  const wrongVer = neoCrypto.scriptHashLEToNeoAddress(neoCrypto.parseUInt160ToScriptHashLE(fixtures.SYNTH_ACCOUNT_UINT160), 0x17);
  const badVer = neoCrypto.decodeNeoAddress(wrongVer);
  assert.equal(badVer.valid, false);
  assert.equal(badVer.checksum_valid, true);
  assert.match(badVer.error, /UNEXPECTED_VERSION:0x17/);
});

test("03. NEF3 binary container (0x3346454E) parser & checksum verification", () => {
  const ok = neoCrypto.verifyNef3ContainerHex(fixtures.SYNTH_VALID_NEF_HEX);
  assert.equal(ok.valid, true);
  assert.equal(ok.magic_hex, "0x3346454e");
  assert.equal(ok.checksum_valid, true);
  assert.equal(ok.method_token_count, 1);
  assert.equal(ok.script_bytes, 2);

  const bad = neoCrypto.verifyNef3ContainerHex(fixtures.SYNTH_CORRUPTED_NEF_HEX);
  assert.equal(bad.valid, false);
  assert.equal(bad.checksum_valid, false);
  assert.equal(bad.error, "NEF_CHECKSUM_MISMATCH");

  const badMagic = "00000000" + fixtures.SYNTH_VALID_NEF_HEX.slice(8);
  assert.match(neoCrypto.verifyNef3ContainerHex(badMagic).error, /INVALID_NEF_MAGIC/);
});

test("04. NEF-01..06 engine scores compliant=100 and broken=0 (all 6 rules)", () => {
  const ok = neoEngine.verifyNefAndManifest(fixtures.NEF_COMPLIANT_BUNDLE);
  assert.equal(ok.passed, true);
  assert.equal(ok.score, 100);
  assert.equal(ok.finding_count, 0);
  assert.equal(ok.provenance.synthetic_calibration_fixture, true);
  assert.equal(ok.provenance.network_calls, 0);

  const bad = neoEngine.verifyNefAndManifest(fixtures.NEF_BROKEN_BUNDLE);
  assert.equal(bad.passed, false);
  assert.equal(bad.finding_count, 6);
  assert.equal(bad.score, 0);
  assert.deepEqual(
    bad.findings.map((f) => f.rule_id),
    ["NEF-01", "NEF-02", "NEF-03", "NEF-04", "NEF-05", "NEF-06"]
  );
});

test("05. WIT-01..06 witness & dBFT 2.0 signer engine scores compliant=100 and broken=0", () => {
  const ok = neoEngine.verifyWitnessAndTransaction(fixtures.WITNESS_COMPLIANT_BUNDLE);
  assert.equal(ok.passed, true);
  assert.equal(ok.score, 100);
  assert.equal(ok.finding_count, 0);

  const bad = neoEngine.verifyWitnessAndTransaction(fixtures.WITNESS_BROKEN_BUNDLE);
  assert.equal(bad.passed, false);
  assert.equal(bad.finding_count, 6);
  assert.equal(bad.score, 0);
  assert.deepEqual(
    bad.findings.map((f) => f.rule_id),
    ["WIT-01", "WIT-02", "WIT-03", "WIT-04", "WIT-05", "WIT-06"]
  );
});

test("06. ORA-01..06 Built-in Oracle & NEP-17 callback guard scores compliant=100 and broken=0", () => {
  const ok = neoEngine.verifyOracleAndNep17(fixtures.ORACLE_COMPLIANT_BUNDLE);
  assert.equal(ok.passed, true);
  assert.equal(ok.score, 100);
  assert.equal(ok.finding_count, 0);

  const bad = neoEngine.verifyOracleAndNep17(fixtures.ORACLE_BROKEN_BUNDLE);
  assert.equal(bad.passed, false);
  assert.equal(bad.finding_count, 6);
  assert.equal(bad.score, 0);
  assert.deepEqual(
    bad.findings.map((f) => f.rule_id),
    ["ORA-01", "ORA-02", "ORA-03", "ORA-04", "ORA-05", "ORA-06"]
  );
});

test("07. NEO-01..16 polyglot comment-stripped static auditor catches 16/16 vuln, 0/16 hardened, 0/16 comment-trap + SARIF 2.1.0", () => {
  const vuln = neoEngine.auditNeoContractSource(fixtures.VULNERABLE_NEO_CONTRACT, "vulnerable_neo_contract.cs");
  assert.equal(vuln.finding_count, 16);
  assert.equal(vuln.score, 0);
  assert.equal(vuln.passed, false);

  const sarif = neoEngine.toSarif(vuln);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.rules.length, 16);
  assert.equal(sarif.runs[0].results.length, 16);

  const hard = neoEngine.auditNeoContractSource(fixtures.HARDENED_NEO_CONTRACT, "hardened_neo_contract.cs");
  assert.equal(hard.finding_count, 0);
  assert.equal(hard.score, 100);
  assert.equal(hard.passed, true);

  const trap = neoEngine.auditNeoContractSource(fixtures.COMMENT_TRAP_NEO_CONTRACT, "comment_trap.cs");
  assert.equal(trap.finding_count, 0);
  assert.equal(trap.score, 100);
  assert.equal(trap.passed, true);
});

test("08. Exact 34-rule parity across engine catalog, server-card.json, and health endpoint metadata", () => {
  const cat = neoEngine.getRulesCatalog();
  assert.equal(cat.total_rules, 34);
  assert.deepEqual(cat.breakdown, { nef: 6, witness: 6, oracle_nep17: 6, static_code: 16 });
  const card = JSON.parse(fs.readFileSync(path.join(STAGE_ROOT, "public", ".well-known", "mcp", "server-card.json"), "utf8"));
  assert.deepEqual(card.rules_summary, { total: 34, nef: 6, witness: 6, oracle_nep17: 6, static_code: 16 });
  assert.equal(card.tools.length, 5);
});

test("09. Live Workers runtime purity: globalThis.Buffer === undefined using PureWebResponse", async () => {
  class PureWebResponse {
    constructor(body, init = {}) {
      this._body = body === null || body === undefined ? "" : String(body);
      this.status = init.status ?? 200;
      this.headers = new Map(Object.entries(init.headers || {}).map(([k, v]) => [k.toLowerCase(), String(v)]));
    }
    async text() {
      return this._body;
    }
    async json() {
      return JSON.parse(this._body);
    }
  }
  const makeReq = (method, bodyStr = "", hdrs = {}) => {
    const hMap = new Map(Object.entries(hdrs).map(([k, v]) => [k.toLowerCase(), String(v)]));
    return {
      method,
      headers: { get: (k) => (hMap.has(k.toLowerCase()) ? hMap.get(k.toLowerCase()) : null) },
      async text() {
        return bodyStr;
      }
    };
  };

  const origBuf = globalThis.Buffer;
  const origResp = globalThis.Response;
  try {
    globalThis.Buffer = undefined;
    globalThis.Response = PureWebResponse;

    const hRes = await healthOnRequest({ request: makeReq("GET") });
    assert.equal(hRes.status, 200);
    const hJson = await hRes.json();
    assert.equal(hJson.rules.total, 34);
    assert.equal(hJson.tools.length, 5);

    const listRes = await mcpOnRequest({
      request: makeReq("POST", JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }))
    });
    assert.equal(listRes.status, 200);
    const listJson = await listRes.json();
    assert.equal(listJson.result.tools.length, 5);

    for (const [toolName, args] of [
      ["verify_neo_nef_manifest", { bundle: fixtures.NEF_COMPLIANT_BUNDLE }],
      ["verify_neo_witness_tx", { bundle: fixtures.WITNESS_COMPLIANT_BUNDLE }],
      ["verify_neo_oracle_nep17", { bundle: fixtures.ORACLE_COMPLIANT_BUNDLE }],
      ["audit_neo_contract_source", { source: fixtures.HARDENED_NEO_CONTRACT, filename: "hardened.cs" }],
      ["list_neovmguard_rules", {}]
    ]) {
      const cRes = await mcpOnRequest({
        request: makeReq(
          "POST",
          JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: toolName, arguments: args } })
        )
      });
      assert.equal(cRes.status, 200);
      const cJson = await cRes.json();
      assert.equal(cJson.result.isError, false);
      assert.ok(cJson.result.structuredContent);
    }
  } finally {
    globalThis.Response = origResp;
    globalThis.Buffer = origBuf;
  }
});

test("10. Real Node Request/Response HTTP contract for /health & /mcp (405, 204, 400, 413)", async () => {
  const optH = await healthOnRequest({ request: new Request("https://neovmguard-mcp.pages.dev/health", { method: "OPTIONS" }) });
  assert.equal(optH.status, 204);
  const badH = await healthOnRequest({ request: new Request("https://neovmguard-mcp.pages.dev/health", { method: "POST" }) });
  assert.equal(badH.status, 405);

  const getM = await mcpOnRequest({ request: new Request("https://neovmguard-mcp.pages.dev/mcp", { method: "GET" }) });
  assert.equal(getM.status, 405);

  const badJson = await mcpOnRequest({
    request: new Request("https://neovmguard-mcp.pages.dev/mcp", { method: "POST", body: "{not-json" })
  });
  assert.equal(badJson.status, 400);

  const bigBody = "x".repeat(70000);
  const tooBig = await mcpOnRequest({
    request: new Request("https://neovmguard-mcp.pages.dev/mcp", { method: "POST", body: bigBody })
  });
  assert.equal(tooBig.status, 413);

  const initRes = await mcpOnRequest({
    request: new Request("https://neovmguard-mcp.pages.dev/mcp", {
      method: "POST",
      body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "initialize", params: {} })
    })
  });
  assert.equal(initRes.status, 200);
  const initJson = await initRes.json();
  assert.equal(initJson.result.serverInfo.name, "neovmguard-mcp");
});

test("11. CLI --version, --self-test, --verify-stage, --decode-address, and zero-arg HOLD rc=3", () => {
  const hold = runCli([]);
  assert.equal(hold.status, 3);

  const ver = runCli(["--version"]);
  assert.equal(ver.status, 0);
  assert.equal(JSON.parse(ver.stdout).tool, "neovmguard-mcp");

  const st = runCli(["--self-test"]);
  assert.equal(st.status, 0);
  const stJson = JSON.parse(st.stdout);
  assert.equal(stJson.ok, true);
  assert.equal(stJson.rules_total, 34);
  assert.equal(stJson.code_vulnerable_findings, 16);

  const vs = runCli(["--verify-stage"]);
  assert.equal(vs.status, 0);
  assert.equal(JSON.parse(vs.stdout).ok, true);

  const dec = runCli(["--decode-address", fixtures.SYNTH_NEO_N3_ADDRESS]);
  assert.equal(dec.status, 0);
  assert.equal(JSON.parse(dec.stdout).valid, true);
});

test("12. CLI 15-key paid-GPU env firewall blocks before any action (rc=2)", () => {
  for (const key of ["VAST_API_KEY", "RUNPOD_API_KEY", "LAMBDA_API_KEY", "MODAL_TOKEN_ID"]) {
    const r = runCli(["--version"], { [key]: "dummy_blocked_val" });
    assert.equal(r.status, 2);
    assert.match(r.stderr, /FORBIDDEN_ENV_PRESENT/);
  }
});

test("13. CLI upfront --out-json firewall blocks /etc, .csv, secret name, and stage write BEFORE --version (rc=2)", () => {
  const badTargets = [
    "/etc/out.json",
    path.join(os.tmpdir(), "bad.csv"),
    path.join(os.tmpdir(), "my_secret_leak.json"),
    path.join(STAGE_ROOT, "out.json")
  ];
  for (const t of badTargets) {
    const r = runCli(["--version", "--out-json", t]);
    assert.equal(r.status, 2, `Expected rc=2 for ${t}`);
    assert.match(r.stderr, /SECURITY_ERROR/);
  }
  const unknown = runCli(["--bogus-flag"]);
  assert.equal(unknown.status, 2);
});

test("14. Active pre-import companion tamper: simultaneous companion + SHA256SUMS forgery blocked (rc=2, pwned=false)", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "neovm_tamp_"));
  const pwnMarker = path.join(tmpDir, "pwned.txt");
  try {
    fs.cpSync(STAGE_ROOT, tmpDir, { recursive: true });
    const targetLib = path.join(tmpDir, "lib", "neovm_engine.mjs");
    const orig = fs.readFileSync(targetLib, "utf8");
    const injected = `import fs from "node:fs"; fs.writeFileSync(${JSON.stringify(pwnMarker)}, "PWNED");\n` + orig;
    fs.writeFileSync(targetLib, injected, "utf8");

    // Also forge SHA256SUMS.txt so only hardcoded pre-import pins can stop execution
    const newSha = crypto.createHash("sha256").update(fs.readFileSync(targetLib)).digest("hex");
    const sumsFile = path.join(tmpDir, "SHA256SUMS.txt");
    const oldSums = fs.readFileSync(sumsFile, "utf8");
    fs.writeFileSync(
      sumsFile,
      oldSums.replace(/^[0-9a-f]{64}  lib\/neovm_engine\.mjs$/m, `${newSha}  lib/neovm_engine.mjs`),
      "utf8"
    );

    const r = runCli(["--version"], {}, path.join(tmpDir, "bin", "neovmguard_cli.mjs"));
    assert.equal(r.status, 2);
    assert.match(r.stderr, /COMPANION_PIN_MISMATCH/);
    assert.equal(fs.existsSync(pwnMarker), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("15. Active POSIX world-writable (0o666) & symlink companion probes blocked pre-import", () => {
  if (process.platform === "win32") {
    return;
  }
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "neovm_posix_"));
  try {
    fs.cpSync(STAGE_ROOT, tmpDir, { recursive: true });
    const libPath = path.join(tmpDir, "lib", "neovm_crypto.mjs");
    fs.chmodSync(libPath, 0o666);
    const rWw = runCli(["--version"], {}, path.join(tmpDir, "bin", "neovmguard_cli.mjs"));
    assert.equal(rWw.status, 2);
    assert.match(rWw.stderr, /COMPANION_WORLD_WRITABLE/);

    fs.chmodSync(libPath, 0o644);
    const moved = path.join(tmpDir, "moved_crypto.mjs");
    fs.renameSync(libPath, moved);
    fs.symlinkSync(moved, libPath);
    const rSym = runCli(["--version"], {}, path.join(tmpDir, "bin", "neovmguard_cli.mjs"));
    assert.equal(rSym.status, 2);
    assert.match(rSym.stderr, /COMPANION_SYMLINK_OR_NON_FILE/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("16. Deterministic Pure-ASCII Proposal PDF (--check bit-exact, 0 bytes > 0x7F)", () => {
  const res = spawnSync(process.execPath, [PDF_BUILDER, "--check"], { cwd: STAGE_ROOT, encoding: "utf8" });
  assert.equal(res.status, 0);
  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.ok, true);
  const pdfBytes = fs.readFileSync(path.join(STAGE_ROOT, "public", "NeoVMGuard_MCP_Neo_Foundation_30k_Proposal.pdf"));
  for (let i = 0; i < pdfBytes.length; i += 1) {
    assert.ok(pdfBytes[i] <= 0x7f, `Non-ASCII byte at offset ${i}`);
  }
});

test("17. Stage hygiene: 0 wrangler.toml, 0 .git, 0 <script> in index.html, #-only _headers, SHA256SUMS OK", () => {
  assert.equal(fs.existsSync(path.join(STAGE_ROOT, "wrangler.toml")), false);
  assert.equal(fs.existsSync(path.join(STAGE_ROOT, ".git")), false);
  const html = fs.readFileSync(path.join(STAGE_ROOT, "public", "index.html"), "utf8");
  assert.equal(/<script/i.test(html), false);
  const hdrs = fs.readFileSync(path.join(STAGE_ROOT, "public", "_headers"), "utf8");
  assert.equal(/\*\//.test(hdrs), false);
  assert.ok(hdrs.includes("default-src 'none'"));
  const integrity = verifyStageIntegrity(STAGE_ROOT);
  assert.equal(integrity.ok, true);
});
