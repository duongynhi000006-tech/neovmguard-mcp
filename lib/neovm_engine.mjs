// Pure Web-Standard JS ESM Neo N3 Security Verification Engine (34 Deterministic Rules).
// Strict Cloudflare Pages Workers edge purity, zero third-party dependencies.
// Covers NEF-01..06, WIT-01..06, ORA-01..06, and polyglot NEO-01..16 (OASIS SARIF 2.1.0).

import {
  NEO_N3_GAS_CONTRACT_HASH,
  NEO_N3_NEO_CONTRACT_HASH,
  NEO_N3_ORACLE_CONTRACT_HASH,
  buildSingleSigVerificationScript,
  computeInteropHashHex,
  decodeNeoAddress,
  formatUInt160FromScriptHashLE,
  hash160Bytes,
  hexToBytes,
  merkleRootFromCanonicalItems,
  verifyNef3ContainerHex
} from "./neovm_crypto.mjs";

export const NEOVMGUARD_VERSION = "1.0.0";
export const MAX_VALID_UNTIL_BLOCK_INCREMENT = 5760n; // Neo N3 mainnet ~24h at 15s dBFT 2.0 blocks
export const MIN_ORACLE_RESPONSE_GAS_DATOSHI = 10000000n; // 0.1 GAS (1 GAS = 10^8 datoshi)
export const MAX_SAFE_SYSTEM_FEE_DATOSHI = 2000000000n; // 20 GAS deterministic safety cap
export const MAX_SAFE_NETWORK_FEE_DATOSHI = 100000000n; // 1 GAS deterministic safety cap
export const ZERO_UINT160 = "0x0000000000000000000000000000000000000000";

export const NEF_RULES = [
  { id: "NEF-01", category: "nef", severity: "CRITICAL", penalty: 20, title: "Invalid Neo N3 Base58Check (0x35) address or UInt160 script hash" },
  { id: "NEF-02", category: "nef", severity: "CRITICAL", penalty: 20, title: "Invalid NEF3 container magic (0x3346454E), empty script, or Hash256 checksum mismatch" },
  { id: "NEF-03", category: "nef", severity: "CRITICAL", penalty: 20, title: "Over-permissive manifest wildcard permission (contract='*' and methods='*')" },
  { id: "NEF-04", category: "nef", severity: "HIGH", penalty: 15, title: "Unrestricted manifest trusts='*' wildcard exposing callers to delegate hijacking" },
  { id: "NEF-05", category: "nef", severity: "HIGH", penalty: 15, title: "Mutable ContractManagement.Update/Destroy enabled without multisig/committee quorum" },
  { id: "NEF-06", category: "nef", severity: "MEDIUM", penalty: 10, title: "Missing NEP-17/NEP-11 standard declaration or ABI transfer/callback signature mismatch" }
];

export const WITNESS_RULES = [
  { id: "WIT-01", category: "witness", severity: "CRITICAL", penalty: 25, title: "Unconstrained WitnessScope.Global (0x80) signer enabling total wallet drain" },
  { id: "WIT-02", category: "witness", severity: "HIGH", penalty: 15, title: "CustomContracts/CustomGroups scope missing allowlist or containing zero/wildcard hash" },
  { id: "WIT-03", category: "witness", severity: "HIGH", penalty: 15, title: "GAS systemFee/networkFee out of safe BigInt datoshi bounds or validUntilBlock > 5760" },
  { id: "WIT-04", category: "witness", severity: "CRITICAL", penalty: 20, title: "CheckWitness bypassed or bound to tx.Sender instead of explicit from account" },
  { id: "WIT-05", category: "witness", severity: "HIGH", penalty: 15, title: "WitnessRules (0x40) contains unconditional Allow Boolean(true) equivalent to Global" },
  { id: "WIT-06", category: "witness", severity: "MEDIUM", penalty: 10, title: "Signer verification script Hash160 does not match declared account UInt160" }
];

export const ORACLE_RULES = [
  { id: "ORA-01", category: "oracle_nep17", severity: "CRITICAL", penalty: 25, title: "onOracleResponse missing strict CallingScriptHash == OracleContract.Hash check" },
  { id: "ORA-02", category: "oracle_nep17", severity: "HIGH", penalty: 15, title: "Oracle request JSONPath filter unbounded/missing or gasForResponse < 0.1 GAS" },
  { id: "ORA-03", category: "oracle_nep17", severity: "HIGH", penalty: 15, title: "Oracle callback omits OracleResponseCode.Success (0x00) or replay nonce validation" },
  { id: "ORA-04", category: "oracle_nep17", severity: "CRITICAL", penalty: 20, title: "onNEP17Payment callback omits CallingScriptHash trusted asset allowlist verification" },
  { id: "ORA-05", category: "oracle_nep17", severity: "HIGH", penalty: 15, title: "Untrusted external Contract.Call invoked with CallFlags.All (0x0f) instead of least privilege" },
  { id: "ORA-06", category: "oracle_nep17", severity: "MEDIUM", penalty: 10, title: "State mutated after external Contract.Call without reentrancy storage lock" }
];

export const STATIC_CODE_RULES = [
  { id: "NEO-01", category: "static_code", severity: "CRITICAL", penalty: 8, title: "Hardcoded WitnessScope.Global (0x80) in transaction signer" },
  { id: "NEO-02", category: "static_code", severity: "CRITICAL", penalty: 8, title: "Privileged contract entrypoint missing Runtime.CheckWitness authorization" },
  { id: "NEO-03", category: "static_code", severity: "CRITICAL", penalty: 8, title: "onNEP17Payment/onNEP11Payment missing CallingScriptHash asset verification" },
  { id: "NEO-04", category: "static_code", severity: "CRITICAL", penalty: 8, title: "onOracleResponse missing Oracle.Hash caller authentication" },
  { id: "NEO-05", category: "static_code", severity: "HIGH", penalty: 6, title: "External Contract.Call using over-privileged CallFlags.All (0x0f)" },
  { id: "NEO-06", category: "static_code", severity: "CRITICAL", penalty: 8, title: "Unprotected ContractManagement.Update or ContractManagement.Destroy" },
  { id: "NEO-07", category: "static_code", severity: "HIGH", penalty: 6, title: "Wildcard ContractPermission('*', '*') or ContractTrust('*') manifest attribute" },
  { id: "NEO-08", category: "static_code", severity: "MEDIUM", penalty: 4, title: "Unbounded Storage.Find loop risking NeoVM GAS exhaustion DoS" },
  { id: "NEO-09", category: "static_code", severity: "MEDIUM", penalty: 4, title: "Runtime.GetTime/GetRandom used for unverified lottery/auction randomness" },
  { id: "NEO-10", category: "static_code", severity: "HIGH", penalty: 6, title: "NEP-17 transfer missing negative-amount guard (amount <= 0 BigInteger drain)" },
  { id: "NEO-11", category: "static_code", severity: "HIGH", penalty: 6, title: "Transaction.Sender used directly as authority instead of CheckWitness(from)" },
  { id: "NEO-12", category: "static_code", severity: "MEDIUM", penalty: 4, title: "Raw unprefixed Storage.Put key risking cross-map storage namespace collision" },
  { id: "NEO-13", category: "static_code", severity: "HIGH", penalty: 6, title: "Oracle.Request using insecure plaintext http:// URL or unsanitized URL input" },
  { id: "NEO-14", category: "static_code", severity: "CRITICAL", penalty: 8, title: "Hardcoded Neo WIF private key or RPC credential embedded in source" },
  { id: "NEO-15", category: "static_code", severity: "MEDIUM", penalty: 4, title: "Floating-point arithmetic (float/double) in GAS/NEO datoshi financial math" },
  { id: "NEO-16", category: "static_code", severity: "HIGH", penalty: 6, title: "Discarded boolean return value from NEP-17 Transfer or Contract.Call" }
];

export const ALL_RULES = [...NEF_RULES, ...WITNESS_RULES, ...ORACLE_RULES, ...STATIC_CODE_RULES];

const RULE_MAP = new Map(ALL_RULES.map((r) => [r.id, r]));

export const NEO_N3_INTEROP_HASHES = {
  "System.Crypto.CheckSig": computeInteropHashHex("System.Crypto.CheckSig"),
  "System.Runtime.CheckWitness": computeInteropHashHex("System.Runtime.CheckWitness"),
  "System.Contract.Call": computeInteropHashHex("System.Contract.Call"),
  "System.Storage.Put": computeInteropHashHex("System.Storage.Put"),
  "System.Runtime.Notify": computeInteropHashHex("System.Runtime.Notify")
};

function parseBigIntStrict(val) {
  if (typeof val === "bigint") return val;
  if (typeof val === "number") {
    if (!Number.isSafeInteger(val)) return null;
    return BigInt(val);
  }
  if (typeof val === "string" && /^-?[0-9]+$/.test(val.trim())) {
    return BigInt(val.trim());
  }
  return null;
}

function isValidUInt160(str) {
  return typeof str === "string" && /^0x[0-9a-fA-F]{40}$/.test(str);
}

function makeFinding(ruleId, detail, evidence = null) {
  const meta = RULE_MAP.get(ruleId);
  const f = {
    rule_id: ruleId,
    severity: meta ? meta.severity : "HIGH",
    penalty: meta ? meta.penalty : 10,
    title: meta ? meta.title : ruleId,
    detail: String(detail)
  };
  if (evidence !== null && evidence !== undefined) {
    f.evidence = evidence;
  }
  return f;
}

function scoreFromFindings(findings) {
  let pen = 0;
  for (const f of findings) pen += f.penalty;
  return pen >= 100 ? 0 : 100 - pen;
}

function buildProvenance(bundle) {
  return {
    synthetic_calibration_fixture: Boolean(bundle && bundle.synthetic_calibration_fixture !== false),
    network_calls: 0,
    live_mainnet_broadcast: false
  };
}

export function verifyNefAndManifest(bundle) {
  const b = bundle && typeof bundle === "object" ? bundle : {};
  const findings = [];

  // NEF-01: Base58Check 0x35 address and UInt160 script hash consistency
  const addrRes = decodeNeoAddress(b.deployer_address || "");
  const declaredHash = typeof b.contract_hash === "string" ? b.contract_hash.toLowerCase() : "";
  if (!addrRes.valid || !isValidUInt160(declaredHash) || declaredHash === ZERO_UINT160) {
    findings.push(
      makeFinding(
        "NEF-01",
        `Address valid=${addrRes.valid} (${addrRes.error || "ok"}), contract_hash=${declaredHash || "missing"}`,
        { address_error: addrRes.error, contract_hash: declaredHash }
      )
    );
  }

  // NEF-02: NEF3 container binary magic (0x3346454E) and Hash256 checksum
  const nefRes = verifyNef3ContainerHex(b.nef_hex || "");
  if (!nefRes.valid) {
    findings.push(
      makeFinding("NEF-02", `NEF3 container failed validation: ${nefRes.error}`, {
        magic_hex: nefRes.magic_hex,
        checksum_valid: nefRes.checksum_valid
      })
    );
  }

  // NEF-03: Manifest wildcard permissions
  const manifest = b.manifest && typeof b.manifest === "object" ? b.manifest : {};
  const perms = Array.isArray(manifest.permissions) ? manifest.permissions : [];
  const hasWildcardPerm = perms.some(
    (p) => p && String(p.contract) === "*" && (String(p.methods) === "*" || (Array.isArray(p.methods) && p.methods.includes("*")))
  );
  if (hasWildcardPerm) {
    findings.push(
      makeFinding("NEF-03", "Manifest declares wildcard permission {contract: '*', methods: '*'}")
    );
  }

  // NEF-04: Manifest wildcard trusts
  const trusts = manifest.trusts;
  const hasWildcardTrust = trusts === "*" || (Array.isArray(trusts) && trusts.includes("*"));
  if (hasWildcardTrust) {
    findings.push(
      makeFinding("NEF-04", "Manifest sets trusts='*', allowing arbitrary external contract impersonation")
    );
  }

  // NEF-05: Mutable upgrade/destroy governance
  const gov = b.upgrade_governance && typeof b.upgrade_governance === "object" ? b.upgrade_governance : {};
  const isMutable = Boolean(gov.mutable_update_enabled || gov.destroy_enabled);
  const sigThreshold = Number.isInteger(gov.multisig_threshold) ? gov.multisig_threshold : 0;
  const timelockBlocks = parseBigIntStrict(gov.timelock_blocks ?? 0);
  if (isMutable && (sigThreshold < 2 || timelockBlocks === null || timelockBlocks < 240n)) {
    findings.push(
      makeFinding(
        "NEF-05",
        `Mutable update/destroy lacks >=2-of-N multisig (got ${sigThreshold}) or >=240-block (~1h) timelock`
      )
    );
  }

  // NEF-06: Supported standards & ABI signature parity
  const stds = Array.isArray(manifest.supportedstandards) ? manifest.supportedstandards : [];
  const abiMethods = Array.isArray(manifest.abi && manifest.abi.methods) ? manifest.abi.methods : [];
  const methodMap = new Map(abiMethods.map((m) => [String(m.name || ""), m]));
  let stdIssue = null;
  if (stds.length === 0) {
    stdIssue = "Manifest supportedstandards is empty";
  } else if (stds.includes("NEP-17")) {
    const tr = methodMap.get("transfer");
    const bal = methodMap.get("balanceOf");
    const dec = methodMap.get("decimals");
    const sym = methodMap.get("symbol");
    const ts = methodMap.get("totalSupply");
    if (!tr || !Array.isArray(tr.parameters) || tr.parameters.length !== 4 || !bal || !dec || !sym || !ts) {
      stdIssue = "NEP-17 declared but required ABI methods (symbol/decimals/totalSupply/balanceOf/transfer[4]) incomplete";
    }
  }
  if (stdIssue) {
    findings.push(makeFinding("NEF-06", stdIssue));
  }

  const score = scoreFromFindings(findings);
  const receiptItems = [
    { engine: "nef", version: NEOVMGUARD_VERSION },
    { deployer_script_hash: addrRes.script_hash_uint160, nef_valid: nefRes.valid, script_bytes: nefRes.script_bytes },
    ...findings.map((f) => ({ rule_id: f.rule_id, severity: f.severity, detail: f.detail }))
  ];

  return {
    engine: "verify_neo_nef_manifest",
    version: NEOVMGUARD_VERSION,
    passed: findings.length === 0,
    score,
    finding_count: findings.length,
    rules_checked: NEF_RULES.length,
    deployer_address_check: addrRes,
    nef_container_check: nefRes,
    findings,
    merkle_root_sha256: merkleRootFromCanonicalItems(receiptItems),
    provenance: buildProvenance(b)
  };
}

export function verifyWitnessAndTransaction(bundle) {
  const b = bundle && typeof bundle === "object" ? bundle : {};
  const findings = [];
  const signers = Array.isArray(b.signers) ? b.signers : [];

  // WIT-01: WitnessScope.Global (0x80)
  let hasGlobalScope = false;
  let hasBadCustomScope = false;
  let hasUnconditionalAllowRule = false;
  let hasScriptMismatch = false;

  for (const s of signers) {
    if (!s || typeof s !== "object") continue;
    const scopeMask = Number.isInteger(s.scope_mask) ? s.scope_mask : 0;
    const scopes = Array.isArray(s.scopes) ? s.scopes.map((x) => String(x)) : [];
    if ((scopeMask & 0x80) !== 0 || scopes.includes("Global")) {
      hasGlobalScope = true;
    }

    const usesCustomContracts = (scopeMask & 0x10) !== 0 || scopes.includes("CustomContracts");
    const usesCustomGroups = (scopeMask & 0x20) !== 0 || scopes.includes("CustomGroups");
    if (usesCustomContracts) {
      const ac = Array.isArray(s.allowed_contracts) ? s.allowed_contracts : [];
      if (ac.length === 0 || ac.some((h) => !isValidUInt160(h) || h.toLowerCase() === ZERO_UINT160)) {
        hasBadCustomScope = true;
      }
    }
    if (usesCustomGroups) {
      const ag = Array.isArray(s.allowed_groups) ? s.allowed_groups : [];
      if (ag.length === 0 || ag.some((g) => typeof g !== "string" || !/^(02|03)[0-9a-fA-F]{64}$/.test(g))) {
        hasBadCustomScope = true;
      }
    }

    const usesRules = (scopeMask & 0x40) !== 0 || scopes.includes("WitnessRules");
    if (usesRules) {
      const rules = Array.isArray(s.rules) ? s.rules : [];
      if (
        rules.length === 0 ||
        rules.some(
          (r) =>
            r &&
            String(r.action) === "Allow" &&
            r.condition &&
            String(r.condition.type) === "Boolean" &&
            r.condition.expression === true
        )
      ) {
        hasUnconditionalAllowRule = true;
      }
    }

    // WIT-06: Verification script / compressed pubkey -> Hash160 must match declared account UInt160
    const acct = typeof s.account === "string" ? s.account.toLowerCase() : "";
    if (!isValidUInt160(acct) || acct === ZERO_UINT160) {
      hasScriptMismatch = true;
    } else if (typeof s.verification_script_hex === "string" && s.verification_script_hex.length > 0) {
      try {
        const computed = formatUInt160FromScriptHashLE(hash160Bytes(hexToBytes(s.verification_script_hex))).toLowerCase();
        if (computed !== acct) hasScriptMismatch = true;
      } catch (_err) {
        hasScriptMismatch = true;
      }
    } else if (typeof s.compressed_pubkey_hex === "string" && s.compressed_pubkey_hex.length > 0) {
      try {
        const vs = buildSingleSigVerificationScript(s.compressed_pubkey_hex);
        const computed = formatUInt160FromScriptHashLE(hash160Bytes(vs)).toLowerCase();
        if (computed !== acct) hasScriptMismatch = true;
      } catch (_err) {
        hasScriptMismatch = true;
      }
    } else {
      hasScriptMismatch = true;
    }
  }

  if (signers.length === 0) {
    hasScriptMismatch = true;
  }

  if (hasGlobalScope) {
    findings.push(makeFinding("WIT-01", "Signer grants WitnessScope.Global (0x80), exposing all assets to nested calls"));
  }
  if (hasBadCustomScope) {
    findings.push(makeFinding("WIT-02", "CustomContracts/CustomGroups scope has empty allowlist or invalid/zero hash"));
  }

  // WIT-03: BigInt GAS datoshi fees & validUntilBlock window
  const sysFee = parseBigIntStrict(b.system_fee_datoshi);
  const netFee = parseBigIntStrict(b.network_fee_datoshi);
  const curHeight = parseBigIntStrict(b.current_block_height);
  const validUntil = parseBigIntStrict(b.valid_until_block);
  let feeOrWindowErr = null;
  if (sysFee === null || netFee === null || sysFee <= 0n || netFee <= 0n) {
    feeOrWindowErr = "Non-positive or non-integer GAS datoshi fee";
  } else if (sysFee > MAX_SAFE_SYSTEM_FEE_DATOSHI || netFee > MAX_SAFE_NETWORK_FEE_DATOSHI) {
    feeOrWindowErr = `GAS fee exceeds safety cap (systemFee=${sysFee}, networkFee=${netFee})`;
  } else if (curHeight === null || validUntil === null || validUntil <= curHeight) {
    feeOrWindowErr = "validUntilBlock must exceed current_block_height";
  } else if (validUntil - curHeight > MAX_VALID_UNTIL_BLOCK_INCREMENT) {
    feeOrWindowErr = `validUntilBlock increment ${validUntil - curHeight} exceeds Neo N3 max 5760 blocks`;
  }
  if (feeOrWindowErr) {
    findings.push(makeFinding("WIT-03", feeOrWindowErr));
  }

  // WIT-04: CheckWitness bound to explicit from account, not just tx.Sender
  const auth = b.authorization_check && typeof b.authorization_check === "object" ? b.authorization_check : {};
  const txSender = typeof auth.tx_sender === "string" ? auth.tx_sender.toLowerCase() : "";
  const fromAcct = typeof auth.from_account === "string" ? auth.from_account.toLowerCase() : "";
  const checkedTarget = typeof auth.check_witness_target === "string" ? auth.check_witness_target.toLowerCase() : "";
  if (!auth.check_witness_invoked || !isValidUInt160(fromAcct) || checkedTarget !== fromAcct || (txSender && txSender !== fromAcct && checkedTarget === txSender)) {
    findings.push(
      makeFinding(
        "WIT-04",
        `CheckWitness not strictly bound to from_account (${fromAcct || "missing"}); invoked=${Boolean(auth.check_witness_invoked)}, target=${checkedTarget || "none"}`
      )
    );
  }

  if (hasUnconditionalAllowRule) {
    findings.push(makeFinding("WIT-05", "WitnessRules (0x40) contains empty rules or Allow Boolean(true) wildcard"));
  }
  if (hasScriptMismatch) {
    findings.push(makeFinding("WIT-06", "Signer verification script Hash160 does not match declared account UInt160"));
  }

  const score = scoreFromFindings(findings);
  const receiptItems = [
    { engine: "witness", version: NEOVMGUARD_VERSION, signer_count: signers.length },
    { system_fee_datoshi: sysFee !== null ? sysFee.toString() : null, network_fee_datoshi: netFee !== null ? netFee.toString() : null },
    ...findings.map((f) => ({ rule_id: f.rule_id, severity: f.severity, detail: f.detail }))
  ];

  return {
    engine: "verify_neo_witness_tx",
    version: NEOVMGUARD_VERSION,
    passed: findings.length === 0,
    score,
    finding_count: findings.length,
    rules_checked: WITNESS_RULES.length,
    signer_count: signers.length,
    findings,
    merkle_root_sha256: merkleRootFromCanonicalItems(receiptItems),
    provenance: buildProvenance(b)
  };
}

export function verifyOracleAndNep17(bundle) {
  const b = bundle && typeof bundle === "object" ? bundle : {};
  const findings = [];

  const ora = b.oracle && typeof b.oracle === "object" ? b.oracle : {};
  const nep = b.nep17 && typeof b.nep17 === "object" ? b.nep17 : {};
  const ext = b.external_call && typeof b.external_call === "object" ? b.external_call : {};

  // ORA-01: Oracle callback must verify CallingScriptHash == OracleContract.Hash
  const callerExpected = typeof ora.checked_calling_hash === "string" ? ora.checked_calling_hash.toLowerCase() : "";
  if (!ora.verifies_oracle_caller || callerExpected !== NEO_N3_ORACLE_CONTRACT_HASH) {
    findings.push(
      makeFinding(
        "ORA-01",
        `onOracleResponse does not enforce CallingScriptHash == ${NEO_N3_ORACLE_CONTRACT_HASH} (got ${callerExpected || "none"})`
      )
    );
  }

  // ORA-02: JSONPath filter bounded & gasForResponse >= 0.1 GAS (10_000_000 datoshi)
  const filter = typeof ora.jsonpath_filter === "string" ? ora.jsonpath_filter.trim() : "";
  const gasResp = parseBigIntStrict(ora.gas_for_response_datoshi);
  if (
    !filter ||
    !filter.startsWith("$.") ||
    filter.includes("..") ||
    filter.includes("*") ||
    filter.length > 128 ||
    gasResp === null ||
    gasResp < MIN_ORACLE_RESPONSE_GAS_DATOSHI
  ) {
    findings.push(
      makeFinding(
        "ORA-02",
        `Oracle filter (${filter || "empty"}) must be bounded JSONPath without '..'/'*' and gasForResponse >= 10000000 datoshi (0.1 GAS)`
      )
    );
  }

  // ORA-03: OracleResponseCode.Success (0x00) + replay nonce binding
  const respCode = Number.isInteger(ora.expected_response_code) ? ora.expected_response_code : -1;
  if (!ora.checks_response_code_success || respCode !== 0 || !ora.validates_request_nonce) {
    findings.push(
      makeFinding("ORA-03", "Oracle callback must check OracleResponseCode.Success (0x00) and consume single-use request nonce")
    );
  }

  // ORA-04: onNEP17Payment asset allowlist
  const allowAssets = Array.isArray(nep.allowed_asset_hashes) ? nep.allowed_asset_hashes.map((x) => String(x).toLowerCase()) : [];
  const validAssets =
    allowAssets.length > 0 &&
    allowAssets.every((h) => isValidUInt160(h) && h !== ZERO_UINT160) &&
    (allowAssets.includes(NEO_N3_GAS_CONTRACT_HASH) || allowAssets.includes(NEO_N3_NEO_CONTRACT_HASH) || allowAssets.length >= 1);
  if (!nep.verifies_calling_script_hash || !validAssets) {
    findings.push(
      makeFinding("ORA-04", "onNEP17Payment missing strict Runtime.CallingScriptHash check against vetted NEP-17 asset hashes")
    );
  }

  // ORA-05: CallFlags least privilege on untrusted external Contract.Call
  const callFlags = Number.isInteger(ext.call_flags) ? ext.call_flags : 0x0f;
  const targetTrusted = Boolean(ext.target_is_native_or_pinned);
  if (!targetTrusted && (callFlags & 0x0f) === 0x0f) {
    findings.push(
      makeFinding("ORA-05", "Untrusted external Contract.Call passed CallFlags.All (0x0f); restrict to ReadOnly (0x05) or AllowNotify (0x08)")
    );
  }

  // ORA-06: Checks-Effects-Interactions / reentrancy storage guard
  if (Boolean(ext.mutates_state_after_external_call) && !Boolean(ext.has_reentrancy_storage_lock)) {
    findings.push(
      makeFinding("ORA-06", "Contract mutates storage after external Contract.Call without a storage ReentrancyGuard lock")
    );
  }

  const score = scoreFromFindings(findings);
  const receiptItems = [
    { engine: "oracle_nep17", version: NEOVMGUARD_VERSION, oracle_hash: NEO_N3_ORACLE_CONTRACT_HASH },
    { gas_for_response_datoshi: gasResp !== null ? gasResp.toString() : null, call_flags: callFlags },
    ...findings.map((f) => ({ rule_id: f.rule_id, severity: f.severity, detail: f.detail }))
  ];

  return {
    engine: "verify_neo_oracle_nep17",
    version: NEOVMGUARD_VERSION,
    passed: findings.length === 0,
    score,
    finding_count: findings.length,
    rules_checked: ORACLE_RULES.length,
    findings,
    merkle_root_sha256: merkleRootFromCanonicalItems(receiptItems),
    provenance: buildProvenance(b)
  };
}

// Polyglot comment & Python docstring stripper (C#, Go, TypeScript, Python-Boa).
// Preserves exact newline count so reported line numbers are bit-exact across JS and Python.
export function stripPolyglotComments(source) {
  const s = String(source || "");
  const n = s.length;
  const out = [];
  let i = 0;

  while (i < n) {
    const ch = s[i];
    const nxt = i + 1 < n ? s[i + 1] : "";
    const nxt2 = i + 2 < n ? s[i + 2] : "";

    // Python triple-quoted docstrings/comments ("""...""" or '''...''')
    if ((ch === "\"" && nxt === "\"" && nxt2 === "\"") || (ch === "'" && nxt === "'" && nxt2 === "'")) {
      const q = ch;
      out.push(" ", " ", " ");
      i += 3;
      while (i < n) {
        if (s[i] === "\\" && i + 1 < n) {
          out.push(" ", s[i + 1] === "\n" ? "\n" : " ");
          i += 2;
          continue;
        }
        if (s[i] === q && s[i + 1] === q && s[i + 2] === q) {
          out.push(" ", " ", " ");
          i += 3;
          break;
        }
        out.push(s[i] === "\n" ? "\n" : " ");
        i += 1;
      }
      continue;
    }

    // Active double-quoted or single-quoted string literal (preserve content for URL/WIF/attribute rules)
    if (ch === "\"" || ch === "'") {
      const q = ch;
      out.push(ch);
      i += 1;
      while (i < n) {
        const c = s[i];
        if (c === "\\" && i + 1 < n) {
          out.push(c, s[i + 1]);
          i += 2;
          continue;
        }
        out.push(c);
        i += 1;
        if (c === q || c === "\n") break;
      }
      continue;
    }

    // C-style // line comment
    if (ch === "/" && nxt === "/") {
      while (i < n && s[i] !== "\n") {
        out.push(" ");
        i += 1;
      }
      continue;
    }

    // C-style /* ... */ block comment
    if (ch === "/" && nxt === "*") {
      out.push(" ", " ");
      i += 2;
      while (i < n) {
        if (s[i] === "*" && s[i + 1] === "/") {
          out.push(" ", " ");
          i += 2;
          break;
        }
        out.push(s[i] === "\n" ? "\n" : " ");
        i += 1;
      }
      continue;
    }

    // Python # line comment
    if (ch === "#") {
      while (i < n && s[i] !== "\n") {
        out.push(" ");
        i += 1;
      }
      continue;
    }

    out.push(ch);
    i += 1;
  }

  return out.join("");
}

function findFirstLine(lines, regex) {
  for (let idx = 0; idx < lines.length; idx += 1) {
    if (regex.test(lines[idx])) {
      return idx + 1;
    }
  }
  return null;
}

function getMethodWindow(lines, startIdx, maxLines = 18) {
  const end = Math.min(lines.length, startIdx + maxLines);
  const collected = [lines[startIdx]];
  for (let k = startIdx + 1; k < end; k += 1) {
    if (/^\s*(?:public|private|internal|def|func)\b/.test(lines[k])) break;
    collected.push(lines[k]);
  }
  return collected.join("\n");
}

export function auditNeoContractSource(source, filename = "contract.cs") {
  const clean = stripPolyglotComments(source);
  const lines = clean.split("\n");
  const findings = [];

  const pushCodeFinding = (ruleId, lineNo, detail) => {
    const f = makeFinding(ruleId, detail);
    f.line = lineNo;
    f.file = String(filename);
    findings.push(f);
  };

  // NEO-01: WitnessScope.Global or scopes=0x80
  const l01 = findFirstLine(lines, /\bWitnessScope\s*\.\s*Global\b|\bscopes\s*[:=]\s*0x80\b/);
  if (l01 !== null) {
    pushCodeFinding("NEO-01", l01, "WitnessScope.Global (0x80) detected; narrow scope to CalledByEntry or CustomContracts");
  }

  // NEO-02: Privileged entrypoint (Mint/Burn/Withdraw/Pause/SetAdmin) missing CheckWitness
  for (let idx = 0; idx < lines.length; idx += 1) {
    if (/\b(?:public|def|func)\b[^(\n]*\b(?:Mint|Burn|Withdraw|SetAdmin|Pause|mint|burn|withdraw|set_admin)\s*\(/.test(lines[idx])) {
      const win = getMethodWindow(lines, idx, 16);
      if (!/\b(?:CheckWitness|check_witness)\s*\(/.test(win)) {
        pushCodeFinding("NEO-02", idx + 1, "Privileged entrypoint lacks Runtime.CheckWitness(...) authorization check");
        break;
      }
    }
  }

  // NEO-03: onNEP17Payment / onNEP11Payment missing CallingScriptHash check
  for (let idx = 0; idx < lines.length; idx += 1) {
    if (/\b(?:OnNEP17Payment|onNEP17Payment|on_nep17_payment|OnNEP11Payment|onNEP11Payment)\s*\(/.test(lines[idx])) {
      const win = getMethodWindow(lines, idx, 16);
      if (!/\b(?:CallingScriptHash|calling_script_hash|GetCallingScriptHash)\b/.test(win)) {
        pushCodeFinding("NEO-03", idx + 1, "NEP-17/NEP-11 payment callback does not verify Runtime.CallingScriptHash");
        break;
      }
    }
  }

  // NEO-04: onOracleResponse missing Oracle.Hash caller authentication
  for (let idx = 0; idx < lines.length; idx += 1) {
    if (/\b(?:OnOracleResponse|onOracleResponse|on_oracle_response)\s*\(/.test(lines[idx])) {
      const win = getMethodWindow(lines, idx, 16);
      if (!/\b(?:Oracle\.Hash|OracleContract\.Hash|ORACLE_HASH|0xfe924b7cfe89ddd271abaf7210a80a7e11178758)\b/i.test(win)) {
        pushCodeFinding("NEO-04", idx + 1, "Oracle callback does not authenticate CallingScriptHash == Oracle.Hash");
        break;
      }
    }
  }

  // NEO-05: Contract.Call with CallFlags.All / 0x0f
  const l05 = findFirstLine(lines, /\b(?:Contract\.Call|call_contract)\s*\([^;\n]*\b(?:CallFlags\.All|0x0[fF])\b/);
  if (l05 !== null) {
    pushCodeFinding("NEO-05", l05, "External Contract.Call grants CallFlags.All (0x0f); use least-privilege CallFlags");
  }

  // NEO-06: Unprotected ContractManagement.Update / Destroy
  for (let idx = 0; idx < lines.length; idx += 1) {
    if (/\bContractManagement\s*\.\s*(?:Update|Destroy)\s*\(|\b(?:update_contract|destroy_contract)\s*\(/.test(lines[idx])) {
      const preWin = lines.slice(Math.max(0, idx - 8), idx + 2).join("\n");
      if (!/\b(?:CheckWitness|check_witness)\s*\(/.test(preWin)) {
        pushCodeFinding("NEO-06", idx + 1, "ContractManagement.Update/Destroy executed without preceding CheckWitness guard");
        break;
      }
    }
  }

  // NEO-07: Wildcard manifest attribute [ContractPermission("*", "*")] or [ContractTrust("*")]
  const l07 = findFirstLine(
    lines,
    /\[\s*ContractPermission\s*\(\s*"\*"\s*,\s*"\*"\s*\)\s*\]|\[\s*ContractTrust\s*\(\s*"\*"\s*\)\s*\]|"contract"\s*:\s*"\*"[^}\n]*"methods"\s*:\s*"\*"/
  );
  if (l07 !== null) {
    pushCodeFinding("NEO-07", l07, "Wildcard ContractPermission('*', '*') or ContractTrust('*') declared in contract metadata");
  }

  // NEO-08: Unbounded Storage.Find loop without explicit iteration cap
  for (let idx = 0; idx < lines.length; idx += 1) {
    if (/\b(?:Storage\.Find|storage\.find|FindOptions)\b/.test(lines[idx])) {
      const win = getMethodWindow(lines, idx, 10);
      if (/\b(?:while|foreach|for)\b/.test(win) && !/\b(?:maxItems|limit|pageSize|MAX_ITER|count\s*>=|count\s*>)\b/.test(win)) {
        pushCodeFinding("NEO-08", idx + 1, "Unbounded Storage.Find iterator loop lacks pagination/iteration limit (GAS DoS)");
        break;
      }
    }
  }

  // NEO-09: Runtime.GetTime / GetRandom used as direct modulo randomness
  const l09 = findFirstLine(lines, /\bRuntime\s*\.\s*(?:Time|GetTime|GetRandom)\b[^\n;]*%|\b(?:get_random|time)\s*\(\s*\)[^\n;]*%/);
  if (l09 !== null) {
    pushCodeFinding("NEO-09", l09, "Runtime.Time/GetRandom modulo used directly as randomness without commit-reveal or VRF");
  }

  // NEO-10: NEP-17 Transfer missing negative-amount rejection (amount < 0 / amount <= 0)
  for (let idx = 0; idx < lines.length; idx += 1) {
    if (/\b(?:public|def|func)\b[^(\n]*\b(?:Transfer|transfer)\s*\([^)]*\bamount\b/.test(lines[idx])) {
      const win = getMethodWindow(lines, idx, 14);
      if (!/\bamount\s*(?:<|<=)\s*0\b|\b0\s*(?:>|>=)\s*amount\b|\bamount\.Sign\s*<\s*0\b/.test(win)) {
        pushCodeFinding("NEO-10", idx + 1, "NEP-17 Transfer method lacks explicit negative-amount guard (amount < 0)");
        break;
      }
    }
  }

  // NEO-11: Transaction.Sender used directly as authority without CheckWitness
  const l11 = findFirstLine(lines, /\b(?:tx|Transaction)\s*\.\s*Sender\b[^\n;]*(?:==|!=|\bowner\b|\badmin\b)/);
  if (l11 !== null) {
    pushCodeFinding("NEO-11", l11, "Transaction.Sender compared directly for authorization instead of Runtime.CheckWitness");
  }

  // NEO-12: Unprefixed Storage.Put(Storage.CurrentContext, from/key, ...)
  const l12 = findFirstLine(
    lines,
    /\bStorage\s*\.\s*Put\s*\(\s*Storage\s*\.\s*CurrentContext\s*,\s*(?:from|to|account|owner|user)\s*,/
  );
  if (l12 !== null) {
    pushCodeFinding("NEO-12", l12, "Storage.Put uses raw account key without a StorageMap prefix byte (key collision risk)");
  }

  // NEO-13: Oracle.Request with insecure plaintext http:// URL
  const l13 = findFirstLine(lines, /\b(?:Oracle\.Request|oracle_request)\s*\(\s*["']http:\/\//i);
  if (l13 !== null) {
    pushCodeFinding("NEO-13", l13, "Oracle.Request uses plaintext http:// URL instead of authenticated https:// endpoint");
  }

  // NEO-14: Hardcoded Neo WIF private key (52-char K/L Base58) or hardcoded RPC secret
  const l14 = findFirstLine(
    lines,
    /["'][KL][1-9A-HJ-NP-Za-km-z]{51}["']|\b(?:WIF_KEY|PRIVATE_KEY|RPC_PASSWORD)\s*=\s*["'][^"']{16,}["']/
  );
  if (l14 !== null) {
    pushCodeFinding("NEO-14", l14, "Hardcoded Neo WIF private key or RPC credential found in source code");
  }

  // NEO-15: Floating-point arithmetic in financial GAS/NEO calculation
  const l15 = findFirstLine(
    lines,
    /\b(?:double|float|Math\.Floor|Math\.Round)\b[^\n;]*(?:gas|neo|fee|amount|datoshi|price|balance)/i
  );
  if (l15 !== null) {
    pushCodeFinding("NEO-15", l15, "Floating-point arithmetic used in GAS/NEO datoshi calculation; use exact BigInteger/BigInt");
  }

  // NEO-16: Unchecked / discarded return value on GAS.Transfer / NEO.Transfer / Contract.Call
  const l16 = findFirstLine(
    lines,
    /^\s*(?:GAS|NEO|Token)\s*\.\s*Transfer\s*\([^;]+\)\s*;/
  );
  if (l16 !== null) {
    pushCodeFinding("NEO-16", l16, "Boolean return value of NEP-17 Transfer call is discarded instead of asserted/checked");
  }

  const score = scoreFromFindings(findings);
  const receiptItems = [
    { engine: "static_code", version: NEOVMGUARD_VERSION, file: String(filename) },
    ...findings.map((f) => ({ rule_id: f.rule_id, line: f.line, severity: f.severity }))
  ];

  return {
    engine: "audit_neo_contract_source",
    version: NEOVMGUARD_VERSION,
    file: String(filename),
    passed: findings.length === 0,
    score,
    finding_count: findings.length,
    rules_checked: STATIC_CODE_RULES.length,
    findings,
    merkle_root_sha256: merkleRootFromCanonicalItems(receiptItems),
    provenance: {
      synthetic_calibration_fixture: true,
      network_calls: 0,
      live_mainnet_broadcast: false
    }
  };
}

export function toSarif(auditReport) {
  const findings = Array.isArray(auditReport && auditReport.findings) ? auditReport.findings : [];
  const fileUri = (auditReport && auditReport.file) || "contract.cs";
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "NeoVMGuard-MCP",
            version: NEOVMGUARD_VERSION,
            informationUri: "https://neovmguard-mcp.pages.dev",
            rules: STATIC_CODE_RULES.map((r) => ({
              id: r.id,
              shortDescription: { text: r.title },
              defaultConfiguration: {
                level: r.severity === "CRITICAL" || r.severity === "HIGH" ? "error" : "warning"
              }
            }))
          }
        },
        results: findings.map((f) => ({
          ruleId: f.rule_id,
          level: f.severity === "CRITICAL" || f.severity === "HIGH" ? "error" : "warning",
          message: { text: f.detail },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file || fileUri },
                region: { startLine: f.line || 1 }
              }
            }
          ]
        }))
      }
    ]
  };
}

export function getRulesCatalog() {
  return {
    tool: "neovmguard-mcp",
    version: NEOVMGUARD_VERSION,
    license: "MIT",
    total_rules: ALL_RULES.length,
    breakdown: {
      nef: NEF_RULES.length,
      witness: WITNESS_RULES.length,
      oracle_nep17: ORACLE_RULES.length,
      static_code: STATIC_CODE_RULES.length
    },
    neo_n3_constants: {
      address_version_hex: "0x35",
      nef_magic_hex: "0x3346454e",
      oracle_contract_hash: NEO_N3_ORACLE_CONTRACT_HASH,
      gas_contract_hash: NEO_N3_GAS_CONTRACT_HASH,
      neo_contract_hash: NEO_N3_NEO_CONTRACT_HASH,
      max_valid_until_block_increment: Number(MAX_VALID_UNTIL_BLOCK_INCREMENT),
      min_oracle_response_gas_datoshi: MIN_ORACLE_RESPONSE_GAS_DATOSHI.toString(),
      interop_hashes: NEO_N3_INTEROP_HASHES
    },
    rules: ALL_RULES
  };
}
