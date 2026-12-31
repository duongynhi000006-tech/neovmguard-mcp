#!/usr/bin/env node
// Deterministic Pure-ASCII (0 bytes > 0x7F) 1-Page Letter PDF Builder for NeoVMGuard-MCP.
// Programmatic anti-footer-overlap guard (y < 58 throws immediately) + --check bit-exact mode.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STAGE_ROOT = path.resolve(__dirname, "..");
const DEFAULT_PDF_OUT = path.join(STAGE_ROOT, "public", "NeoVMGuard_MCP_Neo_Foundation_30k_Proposal.pdf");

function escapePdfText(str) {
  const s = String(str);
  for (let i = 0; i < s.length; i += 1) {
    const code = s.charCodeAt(i);
    if (code < 0x20 || code > 0x7e) {
      throw new Error(`Non-ASCII or control byte detected in PDF text: U+${code.toString(16)}`);
    }
  }
  return s.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
}

function wrapLines(text, maxChars) {
  const words = String(text).trim().split(/\s+/);
  const lines = [];
  let cur = "";
  for (const w of words) {
    if (!cur) {
      cur = w;
    } else if (cur.length + 1 + w.length <= maxChars) {
      cur += " " + w;
    } else {
      lines.push(cur);
      cur = w;
    }
  }
  if (cur) lines.push(cur);
  return lines;
}

export function buildProposalPdfBytes() {
  const cmds = [];
  const PAGE_W = 612;
  const PAGE_H = 792;
  const MARGIN_X = 44;
  const FOOTER_Y = 34;
  const SAFE_MIN_Y = 58;

  // Header Deep Neo-Obsidian Banner
  cmds.push("0.04 0.11 0.11 rg");
  cmds.push(`0 ${PAGE_H - 96} ${PAGE_W} 96 re f`);
  // Accent Neo N3 Emerald Bar
  cmds.push("0.00 0.80 0.52 rg");
  cmds.push(`0 ${PAGE_H - 100} ${PAGE_W} 4 re f`);

  // Header Text
  cmds.push("1 1 1 rg");
  cmds.push(`BT /F2 17 Tf ${MARGIN_X} ${PAGE_H - 36} Td (${escapePdfText("NeoVMGuard-MCP v1.0.0")}) Tj ET`);
  cmds.push("0.32 0.94 0.70 rg");
  cmds.push(
    `BT /F2 9.2 Tf ${MARGIN_X} ${PAGE_H - 53} Td (${escapePdfText("Offline Neo N3 NEF3, Base58Check 0x35, WitnessScope, Built-in Oracle & NEP-17 Security Verifier")}) Tj ET`
  );
  cmds.push("0.88 0.94 0.92 rg");
  cmds.push(
    `BT /F1 8.1 Tf ${MARGIN_X} ${PAGE_H - 70} Td (${escapePdfText("Neo Foundation General Grants Proposal  |  $30,000 USD / 6 Months ($15,000 USD 3-Month Pilot)  |  0% Equity")}) Tj ET`
  );
  cmds.push(
    `BT /F1 7.9 Tf ${MARGIN_X} ${PAGE_H - 84} Td (${escapePdfText("Applicant: Nguyen Quang Huy (Vietnam, Solo / Legal Entity Optional)  |  MIT  |  github.com/duongynhi000006-tech/neovmguard-mcp")}) Tj ET`
  );

  // Summary Pill Strip
  cmds.push("0.92 0.98 0.95 rg");
  cmds.push(`${MARGIN_X} ${PAGE_H - 134} ${PAGE_W - 2 * MARGIN_X} 24 re f`);
  cmds.push("0.05 0.62 0.42 RG 0.6 w");
  cmds.push(`${MARGIN_X} ${PAGE_H - 134} ${PAGE_W - 2 * MARGIN_X} 24 re S`);
  cmds.push("0.04 0.24 0.16 rg");
  cmds.push(
    `BT /F2 7.8 Tf ${MARGIN_X + 8} ${PAGE_H - 125} Td (${escapePdfText("Live Demo: https://neovmguard-mcp.pages.dev (/health, /mcp)  |  34 Rules (6 NEF + 6 WIT + 6 ORA + 16 NEO)  |  0 Deps")}) Tj ET`
  );

  let y = PAGE_H - 152;

  const drawSection = (numTitle, paragraphs, bullets = []) => {
    cmds.push("0.03 0.44 0.29 rg");
    cmds.push(`BT /F2 9.9 Tf ${MARGIN_X} ${y} Td (${escapePdfText(numTitle)}) Tj ET`);
    y -= 4;
    cmds.push("0.55 0.84 0.72 RG 0.6 w");
    cmds.push(`${MARGIN_X} ${y} m ${PAGE_W - MARGIN_X} ${y} l S`);
    y -= 11.5;

    cmds.push("0.11 0.15 0.18 rg");
    for (const p of paragraphs) {
      for (const line of wrapLines(p, 104)) {
        if (y < SAFE_MIN_Y) {
          throw new Error(`PDF vertical overflow at y=${y} (< ${SAFE_MIN_Y}) near: ${line}`);
        }
        cmds.push(`BT /F1 8.3 Tf ${MARGIN_X} ${y} Td (${escapePdfText(line)}) Tj ET`);
        y -= 10.6;
      }
      y -= 2.4;
    }

    for (const b of bullets) {
      const wrapped = wrapLines(b, 100);
      for (let i = 0; i < wrapped.length; i += 1) {
        if (y < SAFE_MIN_Y) {
          throw new Error(`PDF vertical overflow at y=${y} (< ${SAFE_MIN_Y}) near bullet: ${wrapped[i]}`);
        }
        const prefix = i === 0 ? "- " : "  ";
        cmds.push(`BT /F1 8.1 Tf ${MARGIN_X + 6} ${y} Td (${escapePdfText(prefix + wrapped[i])}) Tj ET`);
        y -= 10.2;
      }
      y -= 1.4;
    }
    y -= 4.5;
  };

  drawSection(
    "1. Team & Project Introduction: Why NeoVMGuard-MCP Complements Neo N3 Tooling",
    [
      "Applicant: Nguyen Quang Huy (independent security engineer, Vietnam; legal entity optional per Neo General Grants guidelines; contact: duongynhi000005@gmail.com). Existing Neo N3 compilers (neo-devpack-dotnet, neo3-boa, neow3j, neo-go) compile source into NEF3 bytecode and manifests, but none provide a unified cross-language security gate for WitnessScope.Global drain risks, unauthenticated onOracleResponse / onNEP17Payment callbacks, CallFlags.All escalation, negative NEP-17 BigInteger transfers, or manifest wildcard permissions.",
      "NeoVMGuard-MCP directly advances Neo Foundation's High-Priority General Grants tracks (Developer Environments, Node API Service, Smart Contract Library, and Built-in Oracle Solution) via an MIT-licensed, zero-dependency CLI, OASIS SARIF 2.1.0 CI engine, and stateless MCP server."
    ]
  );

  drawSection(
    "2. Working v1.0.0 Architecture (Dual-Runtime Bit-Exact JS + Python, 34 Rules)",
    [
      "Already built and verified offline across 34 deterministic rules on explicitly labeled synthetic calibration fixtures (not live Neo N3 mainnet broadcasts), with bit-exact parity between pure Web-Standard JS ESM (0 Buffer/node: deps) and pure Python 3.10+ stdlib:"
    ],
    [
      "NEF3 & Manifest Engine (NEF-01..06): Pure-JS/Python FIPS 180-4 SHA-256 + RIPEMD-160 + Hash160/Hash256, Neo N3 Base58Check (0x35) decoder, NEF3 magic (0x3346454E) & 4-byte checksum validator, wildcard permission/trusts blocker, update quorum, and NEP-17 ABI parity.",
      "WitnessScope & dBFT 2.0 Signer Guard (WIT-01..06): Flags WitnessScope.Global (0x80), empty CustomContracts/CustomGroups, BigInt GAS datoshi caps & validUntilBlock > 5760, tx.Sender spoofing, unconditional Allow Boolean(true) rules, and CheckSig Hash160 mismatches.",
      "Built-in Oracle & NEP-17 Callback Guard (ORA-01..06): Enforces CallingScriptHash == OracleContract.Hash (0xfe924b7c...), bounded JSONPath & >=0.1 GAS response fee, OracleResponseCode.Success/nonce checks, onNEP17Payment asset allowlists, CallFlags least-privilege, and reentrancy locks.",
      "Polyglot Static Auditor (NEO-01..16): Comment-stripped (//, /* */, #, docstrings; 0 FP) C#/Boa/Go/TS scanner with OASIS SARIF 2.1.0 and 5 stateless MCP tools (verify_neo_nef_manifest, verify_neo_witness_tx, verify_neo_oracle_nep17, audit_neo_contract_source, list_neovmguard_rules)."
    ]
  );

  drawSection(
    "3. 6-Month Milestone Roadmap, Budget ($30,000 USD | $15,000 3-Month Pilot) & Risks",
    [],
    [
      "M1 (Months 1-2, $10,000): Full NeoVM bytecode disassembler for NEF3 static opcode checks (SYSCALL interop whitelisting, stack overflow, reentrant CALLT), expanded C#/neo3-boa/neow3j/neo-go AST rules (NEO-17..26), and reusable GitHub Actions SARIF 2.1.0 CI workflow.",
      "M2 (Months 3-4, $10,000): Neo-Express local devnet replay harness testing live WitnessScope, Built-in Oracle, and NEP-17 callback exploits across 25 public Neo N3 repositories, with public benchmark report and upstream security PRs.",
      "M3 (Months 5-6, $10,000): Hardened NEP-17/NEP-11/Oracle reusable smart contract library templates (C# & Boa), zero-telemetry npm/PyPI CLI packages, IDE/MCP developer guides, and Node RPC pre-broadcast policy guard.",
      "Risks & Mitigations: (1) False positives across 4 Neo N3 languages -> mitigated by comment-stripped AST parsers + <2% FP target on 25 public repos; (2) Protocol upgrades (Neo N3 hardforks) -> mitigated by table-driven interop/manifest schema & $0/mo stateless CF Pages ops."
    ]
  );

  if (y < SAFE_MIN_Y) {
    throw new Error(`Final y=${y} violated safe footer margin (${SAFE_MIN_Y})`);
  }

  // Footer rule + footer text
  cmds.push("0.55 0.84 0.72 RG 0.6 w");
  cmds.push(`${MARGIN_X} ${FOOTER_Y + 14} m ${PAGE_W - MARGIN_X} ${FOOTER_Y + 14} l S`);
  cmds.push("0.28 0.36 0.34 rg");
  cmds.push(
    `BT /F1 7.7 Tf ${MARGIN_X} ${FOOTER_Y} Td (${escapePdfText("NeoVMGuard-MCP v1.0.0  |  Nguyen Quang Huy (duongynhi000005@gmail.com)  |  https://neovmguard-mcp.pages.dev  |  Page 1 of 1")}) Tj ET`
  );

  const stream = cmds.join("\n") + "\n";
  const objects = [
    "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
    "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
    `3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${PAGE_W} ${PAGE_H}] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>\nendobj\n`,
    "4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n",
    "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>\nendobj\n",
    `6 0 obj\n<< /Length ${stream.length} >>\nstream\n${stream}endstream\nendobj\n`
  ];

  let pdf = "%PDF-1.4\n%NeoVMGuard-MCP-Pure-ASCII\n";
  const offsets = [0];
  for (const obj of objects) {
    offsets.push(pdf.length);
    pdf += obj;
  }
  const xrefPos = pdf.length;
  pdf += `xref\n0 ${objects.length + 1}\n`;
  pdf += "0000000000 65535 f \n";
  for (let i = 1; i < offsets.length; i += 1) {
    pdf += `${String(offsets[i]).padStart(10, "0")} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;

  const bytes = new TextEncoder().encode(pdf);
  for (let i = 0; i < bytes.length; i += 1) {
    if (bytes[i] > 0x7f) {
      throw new Error(`Non-ASCII byte 0x${bytes[i].toString(16)} at offset ${i}`);
    }
  }
  return bytes;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  const args = process.argv.slice(2);
  const checkMode = args.includes("--check");
  const outIdx = args.indexOf("--out");
  const outPath = outIdx !== -1 && args[outIdx + 1] ? path.resolve(args[outIdx + 1]) : DEFAULT_PDF_OUT;
  const pdfBytes = buildProposalPdfBytes();
  const sha = crypto.createHash("sha256").update(pdfBytes).digest("hex");

  if (checkMode) {
    if (!fs.existsSync(outPath)) {
      process.stderr.write(`PDF_CHECK_FAILED:MISSING:${outPath}\n`);
      process.exitCode = 1;
    } else {
      const disk = fs.readFileSync(outPath);
      const diskSha = crypto.createHash("sha256").update(disk).digest("hex");
      const ok = disk.length === pdfBytes.length && diskSha === sha;
      process.stdout.write(JSON.stringify({ ok, mode: "check", path: outPath, bytes: disk.length, sha256: diskSha }) + "\n");
      process.exitCode = ok ? 0 : 1;
    }
  } else {
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, pdfBytes);
    process.stdout.write(JSON.stringify({ ok: true, mode: "build", path: outPath, bytes: pdfBytes.length, sha256: sha }) + "\n");
  }
}
