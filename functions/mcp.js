// Pure Web-Standard Cloudflare Pages Function: Stateless JSON-RPC 2.0 MCP Server (/mcp)
// Strict Cloudflare Pages Workers edge purity, 64 KiB body cap, 5/5 Neo N3 tools.

import {
  NEOVMGUARD_VERSION,
  auditNeoContractSource,
  getRulesCatalog,
  toSarif,
  verifyNefAndManifest,
  verifyOracleAndNep17,
  verifyWitnessAndTransaction
} from "../lib/neovm_engine.mjs";

const MAX_BODY_BYTES = 65536;
const UTF8_ENC = new TextEncoder();

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type"
};

export const MCP_TOOL_DEFINITIONS = [
  {
    name: "verify_neo_nef_manifest",
    description:
      "Verify Neo N3 Base58Check 0x35 addresses, NEF3 container 0x3346454E magic & Hash256 checksum, manifest permissions/trusts, update governance, and NEP-17 ABI parity (NEF-01..06).",
    inputSchema: {
      type: "object",
      properties: {
        bundle: { type: "object", description: "Neo N3 NEF container & manifest JSON bundle" }
      },
      required: ["bundle"]
    }
  },
  {
    name: "verify_neo_witness_tx",
    description:
      "Verify Neo N3 dBFT 2.0 transaction signers, WitnessScope bitmasks (Global/CustomContracts/WitnessRules), BigInt GAS datoshi fees, validUntilBlock bounds, CheckWitness sender binding, and CheckSig script hashes (WIT-01..06).",
    inputSchema: {
      type: "object",
      properties: {
        bundle: { type: "object", description: "Neo N3 transaction signer & witness scope JSON bundle" }
      },
      required: ["bundle"]
    }
  },
  {
    name: "verify_neo_oracle_nep17",
    description:
      "Verify Neo N3 Built-in Oracle callback caller authentication, JSONPath filter and >=0.1 GAS response fee, OracleResponseCode/nonce replay checks, onNEP17Payment asset allowlists, CallFlags least-privilege, and reentrancy guard (ORA-01..06).",
    inputSchema: {
      type: "object",
      properties: {
        bundle: { type: "object", description: "Neo N3 Built-in Oracle & NEP-17 callback JSON bundle" }
      },
      required: ["bundle"]
    }
  },
  {
    name: "audit_neo_contract_source",
    description:
      "Comment-stripped polyglot static security auditor (C# neo-devpack-dotnet, Python neo3-boa, Go neo-go, TypeScript neon-js) covering NEO-01..16 with optional OASIS SARIF 2.1.0 output.",
    inputSchema: {
      type: "object",
      properties: {
        source: { type: "string", description: "Neo N3 smart contract or dApp source code" },
        filename: { type: "string", description: "Optional source filename (default: contract.cs)" },
        sarif: { type: "boolean", description: "If true, return OASIS SARIF 2.1.0 document" }
      },
      required: ["source"]
    }
  },
  {
    name: "list_neovmguard_rules",
    description:
      "Return the complete 34-rule NeoVMGuard-MCP catalog, Neo N3 interop syscall hashes, and protocol constants.",
    inputSchema: {
      type: "object",
      properties: {}
    }
  }
];

function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      ...CORS_HEADERS,
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders
    }
  });
}

function rpcError(id, code, message, status = 200) {
  return jsonResponse({ jsonrpc: "2.0", id: id ?? null, error: { code, message } }, status);
}

function dispatchTool(name, args) {
  const a = args && typeof args === "object" ? args : {};
  if (name === "verify_neo_nef_manifest") {
    return verifyNefAndManifest(a.bundle || a);
  }
  if (name === "verify_neo_witness_tx") {
    return verifyWitnessAndTransaction(a.bundle || a);
  }
  if (name === "verify_neo_oracle_nep17") {
    return verifyOracleAndNep17(a.bundle || a);
  }
  if (name === "audit_neo_contract_source") {
    const report = auditNeoContractSource(String(a.source || ""), String(a.filename || "contract.cs"));
    return a.sarif ? toSarif(report) : report;
  }
  if (name === "list_neovmguard_rules") {
    return getRulesCatalog();
  }
  throw new Error(`UNKNOWN_TOOL:${name}`);
}

export async function onRequest(context) {
  const req = context && context.request;
  const method = ((req && req.method) || "GET").toUpperCase();

  if (method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }
  if (method !== "POST") {
    return jsonResponse(
      { jsonrpc: "2.0", id: null, error: { code: -32600, message: "METHOD_NOT_ALLOWED" } },
      405,
      { Allow: "POST, OPTIONS" }
    );
  }

  const clRaw = req.headers && typeof req.headers.get === "function" ? req.headers.get("content-length") : null;
  if (clRaw !== null) {
    const clNum = Number(clRaw);
    if (Number.isFinite(clNum) && clNum > MAX_BODY_BYTES) {
      return rpcError(null, -32600, "PAYLOAD_TOO_LARGE", 413);
    }
  }

  let rawText = "";
  try {
    rawText = await req.text();
  } catch (_err) {
    return rpcError(null, -32700, "READ_BODY_FAILED", 400);
  }

  if (UTF8_ENC.encode(rawText).length > MAX_BODY_BYTES) {
    return rpcError(null, -32600, "PAYLOAD_TOO_LARGE", 413);
  }

  let msg;
  try {
    msg = JSON.parse(rawText);
  } catch (_err) {
    return rpcError(null, -32700, "PARSE_ERROR", 400);
  }

  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    return rpcError(msg && msg.id, -32600, "INVALID_REQUEST", 400);
  }

  const id = msg.id !== undefined ? msg.id : null;

  if (msg.method === "initialize") {
    return jsonResponse({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "neovmguard-mcp", version: NEOVMGUARD_VERSION }
      }
    });
  }

  if (msg.method === "notifications/initialized") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  if (msg.method === "tools/list") {
    return jsonResponse({
      jsonrpc: "2.0",
      id,
      result: { tools: MCP_TOOL_DEFINITIONS }
    });
  }

  if (msg.method === "tools/call") {
    const params = msg.params && typeof msg.params === "object" ? msg.params : {};
    const toolName = String(params.name || "");
    try {
      const data = dispatchTool(toolName, params.arguments || {});
      return jsonResponse({
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(data) }],
          structuredContent: data,
          isError: false
        }
      });
    } catch (err) {
      return rpcError(id, -32602, err.message || "TOOL_EXECUTION_ERROR", 200);
    }
  }

  return rpcError(id, -32601, `METHOD_NOT_FOUND:${msg.method}`, 200);
}
