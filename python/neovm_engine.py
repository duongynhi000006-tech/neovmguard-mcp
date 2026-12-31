"""Pure Python 3.10+ stdlib Neo N3 Security Verification Engine Mirror (34 Rules).

Bit-exact mirror of lib/neovm_engine.mjs covering NEF-01..06, WIT-01..06,
ORA-01..06, and polyglot comment-stripped NEO-01..16 (OASIS SARIF 2.1.0).
Zero third-party dependencies, zero assert statements, zero bare except clauses.
"""

from __future__ import annotations

import re
from typing import Any

from neovm_crypto import (
    NEO_N3_GAS_CONTRACT_HASH,
    NEO_N3_NEO_CONTRACT_HASH,
    NEO_N3_ORACLE_CONTRACT_HASH,
    build_single_sig_verification_script,
    compute_interop_hash_hex,
    decode_neo_address,
    format_uint160_from_script_hash_le,
    hash160_bytes,
    hex_to_bytes,
    merkle_root_from_canonical_items,
    verify_nef3_container_hex,
)

NEOVMGUARD_VERSION = "1.0.0"
MAX_VALID_UNTIL_BLOCK_INCREMENT = 5760
MIN_ORACLE_RESPONSE_GAS_DATOSHI = 10000000
MAX_SAFE_SYSTEM_FEE_DATOSHI = 2000000000
MAX_SAFE_NETWORK_FEE_DATOSHI = 100000000
ZERO_UINT160 = "0x0000000000000000000000000000000000000000"

_UINT160_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_PUBKEY33_RE = re.compile(r"^(02|03)[0-9a-fA-F]{64}$")
_INT_STR_RE = re.compile(r"^-?[0-9]+$")

NEF_RULES = [
    {"id": "NEF-01", "category": "nef", "severity": "CRITICAL", "penalty": 20, "title": "Invalid Neo N3 Base58Check (0x35) address or UInt160 script hash"},
    {"id": "NEF-02", "category": "nef", "severity": "CRITICAL", "penalty": 20, "title": "Invalid NEF3 container magic (0x3346454E), empty script, or Hash256 checksum mismatch"},
    {"id": "NEF-03", "category": "nef", "severity": "CRITICAL", "penalty": 20, "title": "Over-permissive manifest wildcard permission (contract='*' and methods='*')"},
    {"id": "NEF-04", "category": "nef", "severity": "HIGH", "penalty": 15, "title": "Unrestricted manifest trusts='*' wildcard exposing callers to delegate hijacking"},
    {"id": "NEF-05", "category": "nef", "severity": "HIGH", "penalty": 15, "title": "Mutable ContractManagement.Update/Destroy enabled without multisig/committee quorum"},
    {"id": "NEF-06", "category": "nef", "severity": "MEDIUM", "penalty": 10, "title": "Missing NEP-17/NEP-11 standard declaration or ABI transfer/callback signature mismatch"},
]

WITNESS_RULES = [
    {"id": "WIT-01", "category": "witness", "severity": "CRITICAL", "penalty": 25, "title": "Unconstrained WitnessScope.Global (0x80) signer enabling total wallet drain"},
    {"id": "WIT-02", "category": "witness", "severity": "HIGH", "penalty": 15, "title": "CustomContracts/CustomGroups scope missing allowlist or containing zero/wildcard hash"},
    {"id": "WIT-03", "category": "witness", "severity": "HIGH", "penalty": 15, "title": "GAS systemFee/networkFee out of safe BigInt datoshi bounds or validUntilBlock > 5760"},
    {"id": "WIT-04", "category": "witness", "severity": "CRITICAL", "penalty": 20, "title": "CheckWitness bypassed or bound to tx.Sender instead of explicit from account"},
    {"id": "WIT-05", "category": "witness", "severity": "HIGH", "penalty": 15, "title": "WitnessRules (0x40) contains unconditional Allow Boolean(true) equivalent to Global"},
    {"id": "WIT-06", "category": "witness", "severity": "MEDIUM", "penalty": 10, "title": "Signer verification script Hash160 does not match declared account UInt160"},
]

ORACLE_RULES = [
    {"id": "ORA-01", "category": "oracle_nep17", "severity": "CRITICAL", "penalty": 25, "title": "onOracleResponse missing strict CallingScriptHash == OracleContract.Hash check"},
    {"id": "ORA-02", "category": "oracle_nep17", "severity": "HIGH", "penalty": 15, "title": "Oracle request JSONPath filter unbounded/missing or gasForResponse < 0.1 GAS"},
    {"id": "ORA-03", "category": "oracle_nep17", "severity": "HIGH", "penalty": 15, "title": "Oracle callback omits OracleResponseCode.Success (0x00) or replay nonce validation"},
    {"id": "ORA-04", "category": "oracle_nep17", "severity": "CRITICAL", "penalty": 20, "title": "onNEP17Payment callback omits CallingScriptHash trusted asset allowlist verification"},
    {"id": "ORA-05", "category": "oracle_nep17", "severity": "HIGH", "penalty": 15, "title": "Untrusted external Contract.Call invoked with CallFlags.All (0x0f) instead of least privilege"},
    {"id": "ORA-06", "category": "oracle_nep17", "severity": "MEDIUM", "penalty": 10, "title": "State mutated after external Contract.Call without reentrancy storage lock"},
]

STATIC_CODE_RULES = [
    {"id": "NEO-01", "category": "static_code", "severity": "CRITICAL", "penalty": 8, "title": "Hardcoded WitnessScope.Global (0x80) in transaction signer"},
    {"id": "NEO-02", "category": "static_code", "severity": "CRITICAL", "penalty": 8, "title": "Privileged contract entrypoint missing Runtime.CheckWitness authorization"},
    {"id": "NEO-03", "category": "static_code", "severity": "CRITICAL", "penalty": 8, "title": "onNEP17Payment/onNEP11Payment missing CallingScriptHash asset verification"},
    {"id": "NEO-04", "category": "static_code", "severity": "CRITICAL", "penalty": 8, "title": "onOracleResponse missing Oracle.Hash caller authentication"},
    {"id": "NEO-05", "category": "static_code", "severity": "HIGH", "penalty": 6, "title": "External Contract.Call using over-privileged CallFlags.All (0x0f)"},
    {"id": "NEO-06", "category": "static_code", "severity": "CRITICAL", "penalty": 8, "title": "Unprotected ContractManagement.Update or ContractManagement.Destroy"},
    {"id": "NEO-07", "category": "static_code", "severity": "HIGH", "penalty": 6, "title": "Wildcard ContractPermission('*', '*') or ContractTrust('*') manifest attribute"},
    {"id": "NEO-08", "category": "static_code", "severity": "MEDIUM", "penalty": 4, "title": "Unbounded Storage.Find loop risking NeoVM GAS exhaustion DoS"},
    {"id": "NEO-09", "category": "static_code", "severity": "MEDIUM", "penalty": 4, "title": "Runtime.GetTime/GetRandom used for unverified lottery/auction randomness"},
    {"id": "NEO-10", "category": "static_code", "severity": "HIGH", "penalty": 6, "title": "NEP-17 transfer missing negative-amount guard (amount <= 0 BigInteger drain)"},
    {"id": "NEO-11", "category": "static_code", "severity": "HIGH", "penalty": 6, "title": "Transaction.Sender used directly as authority instead of CheckWitness(from)"},
    {"id": "NEO-12", "category": "static_code", "severity": "MEDIUM", "penalty": 4, "title": "Raw unprefixed Storage.Put key risking cross-map storage namespace collision"},
    {"id": "NEO-13", "category": "static_code", "severity": "HIGH", "penalty": 6, "title": "Oracle.Request using insecure plaintext http:// URL or unsanitized URL input"},
    {"id": "NEO-14", "category": "static_code", "severity": "CRITICAL", "penalty": 8, "title": "Hardcoded Neo WIF private key or RPC credential embedded in source"},
    {"id": "NEO-15", "category": "static_code", "severity": "MEDIUM", "penalty": 4, "title": "Floating-point arithmetic (float/double) in GAS/NEO datoshi financial math"},
    {"id": "NEO-16", "category": "static_code", "severity": "HIGH", "penalty": 6, "title": "Discarded boolean return value from NEP-17 Transfer or Contract.Call"},
]

ALL_RULES = NEF_RULES + WITNESS_RULES + ORACLE_RULES + STATIC_CODE_RULES
_RULE_MAP = {r["id"]: r for r in ALL_RULES}

NEO_N3_INTEROP_HASHES = {
    "System.Crypto.CheckSig": compute_interop_hash_hex("System.Crypto.CheckSig"),
    "System.Runtime.CheckWitness": compute_interop_hash_hex("System.Runtime.CheckWitness"),
    "System.Contract.Call": compute_interop_hash_hex("System.Contract.Call"),
    "System.Storage.Put": compute_interop_hash_hex("System.Storage.Put"),
    "System.Runtime.Notify": compute_interop_hash_hex("System.Runtime.Notify"),
}


def _parse_int_strict(val: Any) -> int | None:
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, str) and _INT_STR_RE.match(val.strip()):
        return int(val.strip())
    return None


def _is_valid_uint160(val: Any) -> bool:
    return isinstance(val, str) and bool(_UINT160_RE.match(val))


def _make_finding(rule_id: str, detail: str, evidence: Any = None) -> dict[str, Any]:
    meta = _RULE_MAP.get(rule_id)
    f: dict[str, Any] = {
        "rule_id": rule_id,
        "severity": meta["severity"] if meta else "HIGH",
        "penalty": meta["penalty"] if meta else 10,
        "title": meta["title"] if meta else rule_id,
        "detail": str(detail),
    }
    if evidence is not None:
        f["evidence"] = evidence
    return f


def _score_from_findings(findings: list[dict[str, Any]]) -> int:
    pen = sum(int(f["penalty"]) for f in findings)
    return 0 if pen >= 100 else 100 - pen


def _build_provenance(bundle: dict[str, Any]) -> dict[str, Any]:
    flag = bundle.get("synthetic_calibration_fixture")
    return {
        "synthetic_calibration_fixture": bool(flag is not False),
        "network_calls": 0,
        "live_mainnet_broadcast": False,
    }


def verify_nef_and_manifest(bundle: dict[str, Any]) -> dict[str, Any]:
    b = bundle if isinstance(bundle, dict) else {}
    findings: list[dict[str, Any]] = []

    addr_res = decode_neo_address(str(b.get("deployer_address") or ""))
    declared_hash = b.get("contract_hash").lower() if isinstance(b.get("contract_hash"), str) else ""
    if not addr_res["valid"] or not _is_valid_uint160(declared_hash) or declared_hash == ZERO_UINT160:
        valid_str = "true" if addr_res["valid"] else "false"
        findings.append(
            _make_finding(
                "NEF-01",
                f"Address valid={valid_str} ({addr_res['error'] or 'ok'}), contract_hash={declared_hash or 'missing'}",
                {"address_error": addr_res["error"], "contract_hash": declared_hash},
            )
        )

    nef_res = verify_nef3_container_hex(str(b.get("nef_hex") or ""))
    if not nef_res["valid"]:
        findings.append(
            _make_finding(
                "NEF-02",
                f"NEF3 container failed validation: {nef_res['error']}",
                {"magic_hex": nef_res["magic_hex"], "checksum_valid": nef_res["checksum_valid"]},
            )
        )

    manifest = b.get("manifest") if isinstance(b.get("manifest"), dict) else {}
    perms = manifest.get("permissions") if isinstance(manifest.get("permissions"), list) else []
    has_wildcard_perm = any(
        isinstance(p, dict)
        and str(p.get("contract")) == "*"
        and (
            str(p.get("methods")) == "*"
            or (isinstance(p.get("methods"), list) and "*" in p.get("methods"))
        )
        for p in perms
    )
    if has_wildcard_perm:
        findings.append(
            _make_finding("NEF-03", "Manifest declares wildcard permission {contract: '*', methods: '*'}")
        )

    trusts = manifest.get("trusts")
    if trusts == "*" or (isinstance(trusts, list) and "*" in trusts):
        findings.append(
            _make_finding("NEF-04", "Manifest sets trusts='*', allowing arbitrary external contract impersonation")
        )

    gov = b.get("upgrade_governance") if isinstance(b.get("upgrade_governance"), dict) else {}
    is_mutable = bool(gov.get("mutable_update_enabled") or gov.get("destroy_enabled"))
    raw_sig = gov.get("multisig_threshold")
    sig_threshold = raw_sig if isinstance(raw_sig, int) and not isinstance(raw_sig, bool) else 0
    timelock_blocks = _parse_int_strict(gov.get("timelock_blocks", 0))
    if is_mutable and (sig_threshold < 2 or timelock_blocks is None or timelock_blocks < 240):
        findings.append(
            _make_finding(
                "NEF-05",
                f"Mutable update/destroy lacks >=2-of-N multisig (got {sig_threshold}) or >=240-block (~1h) timelock",
            )
        )

    stds = manifest.get("supportedstandards") if isinstance(manifest.get("supportedstandards"), list) else []
    abi = manifest.get("abi") if isinstance(manifest.get("abi"), dict) else {}
    abi_methods = abi.get("methods") if isinstance(abi.get("methods"), list) else []
    method_map = {str(m.get("name") or ""): m for m in abi_methods if isinstance(m, dict)}
    std_issue: str | None = None
    if not stds:
        std_issue = "Manifest supportedstandards is empty"
    elif "NEP-17" in stds:
        tr = method_map.get("transfer")
        bal = method_map.get("balanceOf")
        dec = method_map.get("decimals")
        sym = method_map.get("symbol")
        ts = method_map.get("totalSupply")
        if (
            not tr
            or not isinstance(tr.get("parameters"), list)
            or len(tr["parameters"]) != 4
            or not bal
            or not dec
            or not sym
            or not ts
        ):
            std_issue = "NEP-17 declared but required ABI methods (symbol/decimals/totalSupply/balanceOf/transfer[4]) incomplete"
    if std_issue:
        findings.append(_make_finding("NEF-06", std_issue))

    score = _score_from_findings(findings)
    receipt_items: list[Any] = [
        {"engine": "nef", "version": NEOVMGUARD_VERSION},
        {
            "deployer_script_hash": addr_res["script_hash_uint160"],
            "nef_valid": nef_res["valid"],
            "script_bytes": nef_res["script_bytes"],
        },
    ] + [{"rule_id": f["rule_id"], "severity": f["severity"], "detail": f["detail"]} for f in findings]

    return {
        "engine": "verify_neo_nef_manifest",
        "version": NEOVMGUARD_VERSION,
        "passed": len(findings) == 0,
        "score": score,
        "finding_count": len(findings),
        "rules_checked": len(NEF_RULES),
        "deployer_address_check": addr_res,
        "nef_container_check": nef_res,
        "findings": findings,
        "merkle_root_sha256": merkle_root_from_canonical_items(receipt_items),
        "provenance": _build_provenance(b),
    }


def verify_witness_and_transaction(bundle: dict[str, Any]) -> dict[str, Any]:
    b = bundle if isinstance(bundle, dict) else {}
    findings: list[dict[str, Any]] = []
    signers = b.get("signers") if isinstance(b.get("signers"), list) else []

    has_global = False
    has_bad_custom = False
    has_uncond_allow = False
    has_script_mismatch = False

    for s in signers:
        if not isinstance(s, dict):
            continue
        raw_mask = s.get("scope_mask")
        scope_mask = raw_mask if isinstance(raw_mask, int) and not isinstance(raw_mask, bool) else 0
        scopes = [str(x) for x in s.get("scopes", [])] if isinstance(s.get("scopes"), list) else []
        if (scope_mask & 0x80) != 0 or "Global" in scopes:
            has_global = True

        if (scope_mask & 0x10) != 0 or "CustomContracts" in scopes:
            ac = s.get("allowed_contracts") if isinstance(s.get("allowed_contracts"), list) else []
            if not ac or any(not _is_valid_uint160(h) or str(h).lower() == ZERO_UINT160 for h in ac):
                has_bad_custom = True

        if (scope_mask & 0x20) != 0 or "CustomGroups" in scopes:
            ag = s.get("allowed_groups") if isinstance(s.get("allowed_groups"), list) else []
            if not ag or any(not isinstance(g, str) or not _PUBKEY33_RE.match(g) for g in ag):
                has_bad_custom = True

        if (scope_mask & 0x40) != 0 or "WitnessRules" in scopes:
            rules = s.get("rules") if isinstance(s.get("rules"), list) else []
            if not rules or any(
                isinstance(r, dict)
                and str(r.get("action")) == "Allow"
                and isinstance(r.get("condition"), dict)
                and str(r["condition"].get("type")) == "Boolean"
                and r["condition"].get("expression") is True
                for r in rules
            ):
                has_uncond_allow = True

        acct = s.get("account").lower() if isinstance(s.get("account"), str) else ""
        if not _is_valid_uint160(acct) or acct == ZERO_UINT160:
            has_script_mismatch = True
        elif isinstance(s.get("verification_script_hex"), str) and len(s["verification_script_hex"]) > 0:
            try:
                comp = format_uint160_from_script_hash_le(hash160_bytes(hex_to_bytes(s["verification_script_hex"]))).lower()
                if comp != acct:
                    has_script_mismatch = True
            except ValueError:
                has_script_mismatch = True
        elif isinstance(s.get("compressed_pubkey_hex"), str) and len(s["compressed_pubkey_hex"]) > 0:
            try:
                vs = build_single_sig_verification_script(s["compressed_pubkey_hex"])
                comp = format_uint160_from_script_hash_le(hash160_bytes(vs)).lower()
                if comp != acct:
                    has_script_mismatch = True
            except ValueError:
                has_script_mismatch = True
        else:
            has_script_mismatch = True

    if not signers:
        has_script_mismatch = True

    if has_global:
        findings.append(_make_finding("WIT-01", "Signer grants WitnessScope.Global (0x80), exposing all assets to nested calls"))
    if has_bad_custom:
        findings.append(_make_finding("WIT-02", "CustomContracts/CustomGroups scope has empty allowlist or invalid/zero hash"))

    sys_fee = _parse_int_strict(b.get("system_fee_datoshi"))
    net_fee = _parse_int_strict(b.get("network_fee_datoshi"))
    cur_height = _parse_int_strict(b.get("current_block_height"))
    valid_until = _parse_int_strict(b.get("valid_until_block"))
    fee_err: str | None = None
    if sys_fee is None or net_fee is None or sys_fee <= 0 or net_fee <= 0:
        fee_err = "Non-positive or non-integer GAS datoshi fee"
    elif sys_fee > MAX_SAFE_SYSTEM_FEE_DATOSHI or net_fee > MAX_SAFE_NETWORK_FEE_DATOSHI:
        fee_err = f"GAS fee exceeds safety cap (systemFee={sys_fee}, networkFee={net_fee})"
    elif cur_height is None or valid_until is None or valid_until <= cur_height:
        fee_err = "validUntilBlock must exceed current_block_height"
    elif valid_until - cur_height > MAX_VALID_UNTIL_BLOCK_INCREMENT:
        fee_err = f"validUntilBlock increment {valid_until - cur_height} exceeds Neo N3 max 5760 blocks"
    if fee_err:
        findings.append(_make_finding("WIT-03", fee_err))

    auth = b.get("authorization_check") if isinstance(b.get("authorization_check"), dict) else {}
    tx_sender = auth.get("tx_sender").lower() if isinstance(auth.get("tx_sender"), str) else ""
    from_acct = auth.get("from_account").lower() if isinstance(auth.get("from_account"), str) else ""
    checked_target = auth.get("check_witness_target").lower() if isinstance(auth.get("check_witness_target"), str) else ""
    if (
        not auth.get("check_witness_invoked")
        or not _is_valid_uint160(from_acct)
        or checked_target != from_acct
        or (tx_sender and tx_sender != from_acct and checked_target == tx_sender)
    ):
        inv_str = "true" if auth.get("check_witness_invoked") else "false"
        findings.append(
            _make_finding(
                "WIT-04",
                f"CheckWitness not strictly bound to from_account ({from_acct or 'missing'}); invoked={inv_str}, target={checked_target or 'none'}",
            )
        )

    if has_uncond_allow:
        findings.append(_make_finding("WIT-05", "WitnessRules (0x40) contains empty rules or Allow Boolean(true) wildcard"))
    if has_script_mismatch:
        findings.append(_make_finding("WIT-06", "Signer verification script Hash160 does not match declared account UInt160"))

    score = _score_from_findings(findings)
    receipt_items: list[Any] = [
        {"engine": "witness", "version": NEOVMGUARD_VERSION, "signer_count": len(signers)},
        {
            "system_fee_datoshi": str(sys_fee) if sys_fee is not None else None,
            "network_fee_datoshi": str(net_fee) if net_fee is not None else None,
        },
    ] + [{"rule_id": f["rule_id"], "severity": f["severity"], "detail": f["detail"]} for f in findings]

    return {
        "engine": "verify_neo_witness_tx",
        "version": NEOVMGUARD_VERSION,
        "passed": len(findings) == 0,
        "score": score,
        "finding_count": len(findings),
        "rules_checked": len(WITNESS_RULES),
        "signer_count": len(signers),
        "findings": findings,
        "merkle_root_sha256": merkle_root_from_canonical_items(receipt_items),
        "provenance": _build_provenance(b),
    }


def verify_oracle_and_nep17(bundle: dict[str, Any]) -> dict[str, Any]:
    b = bundle if isinstance(bundle, dict) else {}
    findings: list[dict[str, Any]] = []

    ora = b.get("oracle") if isinstance(b.get("oracle"), dict) else {}
    nep = b.get("nep17") if isinstance(b.get("nep17"), dict) else {}
    ext = b.get("external_call") if isinstance(b.get("external_call"), dict) else {}

    caller_expected = ora.get("checked_calling_hash").lower() if isinstance(ora.get("checked_calling_hash"), str) else ""
    if not ora.get("verifies_oracle_caller") or caller_expected != NEO_N3_ORACLE_CONTRACT_HASH:
        findings.append(
            _make_finding(
                "ORA-01",
                f"onOracleResponse does not enforce CallingScriptHash == {NEO_N3_ORACLE_CONTRACT_HASH} (got {caller_expected or 'none'})",
            )
        )

    filt = ora.get("jsonpath_filter").strip() if isinstance(ora.get("jsonpath_filter"), str) else ""
    gas_resp = _parse_int_strict(ora.get("gas_for_response_datoshi"))
    if (
        not filt
        or not filt.startswith("$.")
        or ".." in filt
        or "*" in filt
        or len(filt) > 128
        or gas_resp is None
        or gas_resp < MIN_ORACLE_RESPONSE_GAS_DATOSHI
    ):
        findings.append(
            _make_finding(
                "ORA-02",
                f"Oracle filter ({filt or 'empty'}) must be bounded JSONPath without '..'/'*' and gasForResponse >= 10000000 datoshi (0.1 GAS)",
            )
        )

    raw_rc = ora.get("expected_response_code")
    resp_code = raw_rc if isinstance(raw_rc, int) and not isinstance(raw_rc, bool) else -1
    if not ora.get("checks_response_code_success") or resp_code != 0 or not ora.get("validates_request_nonce"):
        findings.append(
            _make_finding(
                "ORA-03",
                "Oracle callback must check OracleResponseCode.Success (0x00) and consume single-use request nonce",
            )
        )

    allow_assets = [str(x).lower() for x in nep.get("allowed_asset_hashes", [])] if isinstance(nep.get("allowed_asset_hashes"), list) else []
    valid_assets = len(allow_assets) > 0 and all(_is_valid_uint160(h) and h != ZERO_UINT160 for h in allow_assets)
    if not nep.get("verifies_calling_script_hash") or not valid_assets:
        findings.append(
            _make_finding(
                "ORA-04",
                "onNEP17Payment missing strict Runtime.CallingScriptHash check against vetted NEP-17 asset hashes",
            )
        )

    raw_cf = ext.get("call_flags")
    call_flags = raw_cf if isinstance(raw_cf, int) and not isinstance(raw_cf, bool) else 0x0F
    target_trusted = bool(ext.get("target_is_native_or_pinned"))
    if not target_trusted and (call_flags & 0x0F) == 0x0F:
        findings.append(
            _make_finding(
                "ORA-05",
                "Untrusted external Contract.Call passed CallFlags.All (0x0f); restrict to ReadOnly (0x05) or AllowNotify (0x08)",
            )
        )

    if bool(ext.get("mutates_state_after_external_call")) and not bool(ext.get("has_reentrancy_storage_lock")):
        findings.append(
            _make_finding(
                "ORA-06",
                "Contract mutates storage after external Contract.Call without a storage ReentrancyGuard lock",
            )
        )

    score = _score_from_findings(findings)
    receipt_items: list[Any] = [
        {"engine": "oracle_nep17", "version": NEOVMGUARD_VERSION, "oracle_hash": NEO_N3_ORACLE_CONTRACT_HASH},
        {"gas_for_response_datoshi": str(gas_resp) if gas_resp is not None else None, "call_flags": call_flags},
    ] + [{"rule_id": f["rule_id"], "severity": f["severity"], "detail": f["detail"]} for f in findings]

    return {
        "engine": "verify_neo_oracle_nep17",
        "version": NEOVMGUARD_VERSION,
        "passed": len(findings) == 0,
        "score": score,
        "finding_count": len(findings),
        "rules_checked": len(ORACLE_RULES),
        "findings": findings,
        "merkle_root_sha256": merkle_root_from_canonical_items(receipt_items),
        "provenance": _build_provenance(b),
    }


def strip_polyglot_comments(source: str) -> str:
    s = str(source or "")
    n = len(s)
    out: list[str] = []
    i = 0

    while i < n:
        ch = s[i]
        nxt = s[i + 1] if i + 1 < n else ""
        nxt2 = s[i + 2] if i + 2 < n else ""

        if (ch == '"' and nxt == '"' and nxt2 == '"') or (ch == "'" and nxt == "'" and nxt2 == "'"):
            q = ch
            out.extend([" ", " ", " "])
            i += 3
            while i < n:
                if s[i] == "\\" and i + 1 < n:
                    out.extend([" ", "\n" if s[i + 1] == "\n" else " "])
                    i += 2
                    continue
                if i + 2 < n and s[i] == q and s[i + 1] == q and s[i + 2] == q:
                    out.extend([" ", " ", " "])
                    i += 3
                    break
                out.append("\n" if s[i] == "\n" else " ")
                i += 1
            continue

        if ch in ('"', "'"):
            q = ch
            out.append(ch)
            i += 1
            while i < n:
                c = s[i]
                if c == "\\" and i + 1 < n:
                    out.extend([c, s[i + 1]])
                    i += 2
                    continue
                out.append(c)
                i += 1
                if c == q or c == "\n":
                    break
            continue

        if ch == "/" and nxt == "/":
            while i < n and s[i] != "\n":
                out.append(" ")
                i += 1
            continue

        if ch == "/" and nxt == "*":
            out.extend([" ", " "])
            i += 2
            while i < n:
                if i + 1 < n and s[i] == "*" and s[i + 1] == "/":
                    out.extend([" ", " "])
                    i += 2
                    break
                out.append("\n" if s[i] == "\n" else " ")
                i += 1
            continue

        if ch == "#":
            while i < n and s[i] != "\n":
                out.append(" ")
                i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _find_first_line(lines: list[str], pattern: re.Pattern[str]) -> int | None:
    for idx, line in enumerate(lines):
        if pattern.search(line):
            return idx + 1
    return None


_METHOD_BOUNDARY_RE = re.compile(r"^\s*(?:public|private|internal|def|func)\b")


def _get_method_window(lines: list[str], start_idx: int, max_lines: int = 18) -> str:
    end = min(len(lines), start_idx + max_lines)
    collected = [lines[start_idx]]
    for k in range(start_idx + 1, end):
        if _METHOD_BOUNDARY_RE.search(lines[k]):
            break
        collected.append(lines[k])
    return "\n".join(collected)


def audit_neo_contract_source(source: str, filename: str = "contract.cs") -> dict[str, Any]:
    clean = strip_polyglot_comments(source)
    lines = clean.split("\n")
    findings: list[dict[str, Any]] = []

    def push_code(rule_id: str, line_no: int, detail: str) -> None:
        f = _make_finding(rule_id, detail)
        f["line"] = line_no
        f["file"] = str(filename)
        findings.append(f)

    l01 = _find_first_line(lines, re.compile(r"\bWitnessScope\s*\.\s*Global\b|\bscopes\s*[:=]\s*0x80\b"))
    if l01 is not None:
        push_code("NEO-01", l01, "WitnessScope.Global (0x80) detected; narrow scope to CalledByEntry or CustomContracts")

    p02_decl = re.compile(r"\b(?:public|def|func)\b[^(\n]*\b(?:Mint|Burn|Withdraw|SetAdmin|Pause|mint|burn|withdraw|set_admin)\s*\(")
    p02_cw = re.compile(r"\b(?:CheckWitness|check_witness)\s*\(")
    for idx, ln in enumerate(lines):
        if p02_decl.search(ln):
            if not p02_cw.search(_get_method_window(lines, idx, 16)):
                push_code("NEO-02", idx + 1, "Privileged entrypoint lacks Runtime.CheckWitness(...) authorization check")
                break

    p03_decl = re.compile(r"\b(?:OnNEP17Payment|onNEP17Payment|on_nep17_payment|OnNEP11Payment|onNEP11Payment)\s*\(")
    p03_csh = re.compile(r"\b(?:CallingScriptHash|calling_script_hash|GetCallingScriptHash)\b")
    for idx, ln in enumerate(lines):
        if p03_decl.search(ln):
            if not p03_csh.search(_get_method_window(lines, idx, 16)):
                push_code("NEO-03", idx + 1, "NEP-17/NEP-11 payment callback does not verify Runtime.CallingScriptHash")
                break

    p04_decl = re.compile(r"\b(?:OnOracleResponse|onOracleResponse|on_oracle_response)\s*\(")
    p04_oh = re.compile(r"\b(?:Oracle\.Hash|OracleContract\.Hash|ORACLE_HASH|0xfe924b7cfe89ddd271abaf7210a80a7e11178758)\b", re.I)
    for idx, ln in enumerate(lines):
        if p04_decl.search(ln):
            if not p04_oh.search(_get_method_window(lines, idx, 16)):
                push_code("NEO-04", idx + 1, "Oracle callback does not authenticate CallingScriptHash == Oracle.Hash")
                break

    l05 = _find_first_line(lines, re.compile(r"\b(?:Contract\.Call|call_contract)\s*\([^;\n]*\b(?:CallFlags\.All|0x0[fF])\b"))
    if l05 is not None:
        push_code("NEO-05", l05, "External Contract.Call grants CallFlags.All (0x0f); use least-privilege CallFlags")

    p06_cm = re.compile(r"\bContractManagement\s*\.\s*(?:Update|Destroy)\s*\(|\b(?:update_contract|destroy_contract)\s*\(")
    for idx, ln in enumerate(lines):
        if p06_cm.search(ln):
            pre_win = "\n".join(lines[max(0, idx - 8) : idx + 2])
            if not p02_cw.search(pre_win):
                push_code("NEO-06", idx + 1, "ContractManagement.Update/Destroy executed without preceding CheckWitness guard")
                break

    l07 = _find_first_line(
        lines,
        re.compile(r'\[\s*ContractPermission\s*\(\s*"\*"\s*,\s*"\*"\s*\)\s*\]|\[\s*ContractTrust\s*\(\s*"\*"\s*\)\s*\]|"contract"\s*:\s*"\*"[^}\n]*"methods"\s*:\s*"\*"'),
    )
    if l07 is not None:
        push_code("NEO-07", l07, "Wildcard ContractPermission('*', '*') or ContractTrust('*') declared in contract metadata")

    p08_sf = re.compile(r"\b(?:Storage\.Find|storage\.find|FindOptions)\b")
    p08_loop = re.compile(r"\b(?:while|foreach|for)\b")
    p08_cap = re.compile(r"\b(?:maxItems|limit|pageSize|MAX_ITER|count\s*>=|count\s*>)\b")
    for idx, ln in enumerate(lines):
        if p08_sf.search(ln):
            win = _get_method_window(lines, idx, 10)
            if p08_loop.search(win) and not p08_cap.search(win):
                push_code("NEO-08", idx + 1, "Unbounded Storage.Find iterator loop lacks pagination/iteration limit (GAS DoS)")
                break

    l09 = _find_first_line(lines, re.compile(r"\bRuntime\s*\.\s*(?:Time|GetTime|GetRandom)\b[^\n;]*%|\b(?:get_random|time)\s*\(\s*\)[^\n;]*%"))
    if l09 is not None:
        push_code("NEO-09", l09, "Runtime.Time/GetRandom modulo used directly as randomness without commit-reveal or VRF")

    p10_decl = re.compile(r"\b(?:public|def|func)\b[^(\n]*\b(?:Transfer|transfer)\s*\([^)]*\bamount\b")
    p10_guard = re.compile(r"\bamount\s*(?:<|<=)\s*0\b|\b0\s*(?:>|>=)\s*amount\b|\bamount\.Sign\s*<\s*0\b")
    for idx, ln in enumerate(lines):
        if p10_decl.search(ln):
            if not p10_guard.search(_get_method_window(lines, idx, 14)):
                push_code("NEO-10", idx + 1, "NEP-17 Transfer method lacks explicit negative-amount guard (amount < 0)")
                break

    l11 = _find_first_line(lines, re.compile(r"\b(?:tx|Transaction)\s*\.\s*Sender\b[^\n;]*(?:==|!=|\bowner\b|\badmin\b)"))
    if l11 is not None:
        push_code("NEO-11", l11, "Transaction.Sender compared directly for authorization instead of Runtime.CheckWitness")

    l12 = _find_first_line(lines, re.compile(r"\bStorage\s*\.\s*Put\s*\(\s*Storage\s*\.\s*CurrentContext\s*,\s*(?:from|to|account|owner|user)\s*,"))
    if l12 is not None:
        push_code("NEO-12", l12, "Storage.Put uses raw account key without a StorageMap prefix byte (key collision risk)")

    l13 = _find_first_line(lines, re.compile(r"""\b(?:Oracle\.Request|oracle_request)\s*\(\s*["']http://""", re.I))
    if l13 is not None:
        push_code("NEO-13", l13, "Oracle.Request uses plaintext http:// URL instead of authenticated https:// endpoint")

    l14 = _find_first_line(
        lines,
        re.compile(r"""["'][KL][1-9A-HJ-NP-Za-km-z]{51}["']|\b(?:WIF_KEY|PRIVATE_KEY|RPC_PASSWORD)\s*=\s*["'][^"']{16,}["']"""),
    )
    if l14 is not None:
        push_code("NEO-14", l14, "Hardcoded Neo WIF private key or RPC credential found in source code")

    l15 = _find_first_line(lines, re.compile(r"\b(?:double|float|Math\.Floor|Math\.Round)\b[^\n;]*(?:gas|neo|fee|amount|datoshi|price|balance)", re.I))
    if l15 is not None:
        push_code("NEO-15", l15, "Floating-point arithmetic used in GAS/NEO datoshi calculation; use exact BigInteger/BigInt")

    l16 = _find_first_line(lines, re.compile(r"^\s*(?:GAS|NEO|Token)\s*\.\s*Transfer\s*\([^;]+\)\s*;"))
    if l16 is not None:
        push_code("NEO-16", l16, "Boolean return value of NEP-17 Transfer call is discarded instead of asserted/checked")

    score = _score_from_findings(findings)
    receipt_items: list[Any] = [
        {"engine": "static_code", "version": NEOVMGUARD_VERSION, "file": str(filename)}
    ] + [{"rule_id": f["rule_id"], "line": f["line"], "severity": f["severity"]} for f in findings]

    return {
        "engine": "audit_neo_contract_source",
        "version": NEOVMGUARD_VERSION,
        "file": str(filename),
        "passed": len(findings) == 0,
        "score": score,
        "finding_count": len(findings),
        "rules_checked": len(STATIC_CODE_RULES),
        "findings": findings,
        "merkle_root_sha256": merkle_root_from_canonical_items(receipt_items),
        "provenance": {
            "synthetic_calibration_fixture": True,
            "network_calls": 0,
            "live_mainnet_broadcast": False,
        },
    }


def to_sarif(audit_report: dict[str, Any]) -> dict[str, Any]:
    findings = audit_report.get("findings") if isinstance(audit_report.get("findings"), list) else []
    file_uri = audit_report.get("file") or "contract.cs"
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "NeoVMGuard-MCP",
                        "version": NEOVMGUARD_VERSION,
                        "informationUri": "https://neovmguard-mcp.pages.dev",
                        "rules": [
                            {
                                "id": r["id"],
                                "shortDescription": {"text": r["title"]},
                                "defaultConfiguration": {
                                    "level": "error" if r["severity"] in ("CRITICAL", "HIGH") else "warning"
                                },
                            }
                            for r in STATIC_CODE_RULES
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f["rule_id"],
                        "level": "error" if f["severity"] in ("CRITICAL", "HIGH") else "warning",
                        "message": {"text": f["detail"]},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.get("file") or file_uri},
                                    "region": {"startLine": f.get("line") or 1},
                                }
                            }
                        ],
                    }
                    for f in findings
                ],
            }
        ],
    }


def get_rules_catalog() -> dict[str, Any]:
    return {
        "tool": "neovmguard-mcp",
        "version": NEOVMGUARD_VERSION,
        "license": "MIT",
        "total_rules": len(ALL_RULES),
        "breakdown": {
            "nef": len(NEF_RULES),
            "witness": len(WITNESS_RULES),
            "oracle_nep17": len(ORACLE_RULES),
            "static_code": len(STATIC_CODE_RULES),
        },
        "neo_n3_constants": {
            "address_version_hex": "0x35",
            "nef_magic_hex": "0x3346454e",
            "oracle_contract_hash": NEO_N3_ORACLE_CONTRACT_HASH,
            "gas_contract_hash": NEO_N3_GAS_CONTRACT_HASH,
            "neo_contract_hash": NEO_N3_NEO_CONTRACT_HASH,
            "max_valid_until_block_increment": MAX_VALID_UNTIL_BLOCK_INCREMENT,
            "min_oracle_response_gas_datoshi": str(MIN_ORACLE_RESPONSE_GAS_DATOSHI),
            "interop_hashes": NEO_N3_INTEROP_HASHES,
        },
        "rules": ALL_RULES,
    }
