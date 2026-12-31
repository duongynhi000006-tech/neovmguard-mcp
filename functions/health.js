// Pure Web-Standard Cloudflare Pages Function: GET /health
// Strict Cloudflare Pages Workers edge purity, zero third-party dependencies.

import {
  ALL_RULES,
  NEF_RULES,
  NEOVMGUARD_VERSION,
  ORACLE_RULES,
  STATIC_CODE_RULES,
  WITNESS_RULES
} from "../lib/neovm_engine.mjs";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type"
};

export async function onRequest(context) {
  const method = (context && context.request && context.request.method || "GET").toUpperCase();
  if (method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }
  if (method !== "GET") {
    return new Response(
      JSON.stringify({ ok: false, error: "METHOD_NOT_ALLOWED", allowed: ["GET", "OPTIONS"] }),
      {
        status: 405,
        headers: {
          ...CORS_HEADERS,
          "Content-Type": "application/json; charset=utf-8",
          Allow: "GET, OPTIONS",
          "Cache-Control": "no-store"
        }
      }
    );
  }

  const body = {
    ok: true,
    service: "neovmguard-mcp",
    version: NEOVMGUARD_VERSION,
    license: "MIT",
    stateless: true,
    runtime_dependencies: 0,
    rules: {
      total: ALL_RULES.length,
      nef: NEF_RULES.length,
      witness: WITNESS_RULES.length,
      oracle_nep17: ORACLE_RULES.length,
      static_code: STATIC_CODE_RULES.length
    },
    tools: [
      "verify_neo_nef_manifest",
      "verify_neo_witness_tx",
      "verify_neo_oracle_nep17",
      "audit_neo_contract_source",
      "list_neovmguard_rules"
    ]
  };

  return new Response(JSON.stringify(body), {
    status: 200,
    headers: {
      ...CORS_HEADERS,
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}
