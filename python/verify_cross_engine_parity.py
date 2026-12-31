#!/usr/bin/env python3
"""Bit-exact Cross-Engine Parity Verifier (Python 3.10+ stdlib == JS ESM).

Evaluates 12 canonical Neo N3 verification sections across Python and Node ESM
and verifies zero-bit drift on every section digest and combined parity digest.
Zero third-party dependencies, zero assert statements.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
from typing import Any

STAGE_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(STAGE_ROOT / "python"))

from neovm_crypto import (
    build_single_sig_verification_script,
    canonical_json,
    compute_interop_hash_hex,
    decode_neo_address,
    format_uint160_from_script_hash_le,
    hash160_bytes,
    ripemd160_hex,
    script_hash_le_to_neo_address,
    sha256_hex,
)
from neovm_engine import (
    audit_neo_contract_source,
    get_rules_catalog,
    to_sarif,
    verify_nef_and_manifest,
    verify_oracle_and_nep17,
    verify_witness_and_transaction,
)


def compute_python_sections() -> dict[str, Any]:
    nef_bundles = json.loads((STAGE_ROOT / "fixtures" / "nef_manifest_bundles.json").read_text(encoding="utf-8"))
    wit_bundles = json.loads((STAGE_ROOT / "fixtures" / "witness_tx_bundles.json").read_text(encoding="utf-8"))
    ora_bundles = json.loads((STAGE_ROOT / "fixtures" / "oracle_nep17_bundles.json").read_text(encoding="utf-8"))
    vuln_cs = (STAGE_ROOT / "fixtures" / "vulnerable_neo_contract.cs").read_text(encoding="utf-8")
    hard_cs = (STAGE_ROOT / "fixtures" / "hardened_neo_contract.cs").read_text(encoding="utf-8")

    pubkey = "02a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
    vs = build_single_sig_verification_script(pubkey)
    sh_le = hash160_bytes(vs)
    addr = script_hash_le_to_neo_address(sh_le)

    vuln_rep = audit_neo_contract_source(vuln_cs, "vulnerable_neo_contract.cs")
    hard_rep = audit_neo_contract_source(hard_cs, "hardened_neo_contract.cs")

    return {
        "01_ripemd160_vectors": {
            "empty": ripemd160_hex(""),
            "a": ripemd160_hex("a"),
            "abc": ripemd160_hex("abc"),
            "message_digest": ripemd160_hex("message digest"),
            "alphabet": ripemd160_hex("abcdefghijklmnopqrstuvwxyz"),
        },
        "02_interop_hashes": {
            "CheckSig": compute_interop_hash_hex("System.Crypto.CheckSig"),
            "CheckWitness": compute_interop_hash_hex("System.Runtime.CheckWitness"),
            "Call": compute_interop_hash_hex("System.Contract.Call"),
        },
        "03_base58check_n3_address": {
            "address": addr,
            "uint160": format_uint160_from_script_hash_le(sh_le),
            "decoded": decode_neo_address(addr),
        },
        "04_nef_compliant": verify_nef_and_manifest(nef_bundles["compliant"]),
        "05_nef_broken": verify_nef_and_manifest(nef_bundles["broken"]),
        "06_witness_compliant": verify_witness_and_transaction(wit_bundles["compliant"]),
        "07_witness_broken": verify_witness_and_transaction(wit_bundles["broken"]),
        "08_oracle_compliant": verify_oracle_and_nep17(ora_bundles["compliant"]),
        "09_oracle_broken": verify_oracle_and_nep17(ora_bundles["broken"]),
        "10_code_vulnerable": vuln_rep,
        "11_code_hardened": hard_rep,
        "12_sarif_and_catalog": {
            "sarif_vuln": to_sarif(vuln_rep),
            "catalog": get_rules_catalog(),
        },
    }


def compute_js_sections(node_bin: str = "node") -> dict[str, Any]:
    js_script = (
        "import fs from 'node:fs';"
        "import path from 'node:path';"
        "import * as c from './lib/neovm_crypto.mjs';"
        "import * as e from './lib/neovm_engine.mjs';"
        "const r = (p) => fs.readFileSync(path.resolve(p), 'utf8');"
        "const nefB = JSON.parse(r('fixtures/nef_manifest_bundles.json'));"
        "const witB = JSON.parse(r('fixtures/witness_tx_bundles.json'));"
        "const oraB = JSON.parse(r('fixtures/oracle_nep17_bundles.json'));"
        "const vCs = r('fixtures/vulnerable_neo_contract.cs');"
        "const hCs = r('fixtures/hardened_neo_contract.cs');"
        "const pk = '02a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';"
        "const vs = c.buildSingleSigVerificationScript(pk);"
        "const shLe = c.hash160Bytes(vs);"
        "const addr = c.scriptHashLEToNeoAddress(shLe);"
        "const vRep = e.auditNeoContractSource(vCs, 'vulnerable_neo_contract.cs');"
        "const hRep = e.auditNeoContractSource(hCs, 'hardened_neo_contract.cs');"
        "const out = {"
        "  '01_ripemd160_vectors': { empty: c.ripemd160Hex(''), a: c.ripemd160Hex('a'), abc: c.ripemd160Hex('abc'), message_digest: c.ripemd160Hex('message digest'), alphabet: c.ripemd160Hex('abcdefghijklmnopqrstuvwxyz') },"
        "  '02_interop_hashes': { CheckSig: c.computeInteropHashHex('System.Crypto.CheckSig'), CheckWitness: c.computeInteropHashHex('System.Runtime.CheckWitness'), Call: c.computeInteropHashHex('System.Contract.Call') },"
        "  '03_base58check_n3_address': { address: addr, uint160: c.formatUInt160FromScriptHashLE(shLe), decoded: c.decodeNeoAddress(addr) },"
        "  '04_nef_compliant': e.verifyNefAndManifest(nefB.compliant),"
        "  '05_nef_broken': e.verifyNefAndManifest(nefB.broken),"
        "  '06_witness_compliant': e.verifyWitnessAndTransaction(witB.compliant),"
        "  '07_witness_broken': e.verifyWitnessAndTransaction(witB.broken),"
        "  '08_oracle_compliant': e.verifyOracleAndNep17(oraB.compliant),"
        "  '09_oracle_broken': e.verifyOracleAndNep17(oraB.broken),"
        "  '10_code_vulnerable': vRep,"
        "  '11_code_hardened': hRep,"
        "  '12_sarif_and_catalog': { sarif_vuln: e.toSarif(vRep), catalog: e.getRulesCatalog() }"
        "};"
        "process.stdout.write(c.canonicalJson(out));"
    )
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", js_script],
        cwd=str(STAGE_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"NODE_EXEC_FAILED:rc={proc.returncode}:{proc.stderr[:300]}")
    return json.loads(proc.stdout)


def main() -> int:
    node_bin = sys.argv[1] if len(sys.argv) > 1 else "node"
    py_sec = compute_python_sections()
    js_sec = compute_js_sections(node_bin=node_bin)

    mismatches: list[str] = []
    section_digests: dict[str, str] = {}
    for key in sorted(py_sec.keys()):
        py_canon = canonical_json(py_sec[key])
        js_canon = canonical_json(js_sec.get(key))
        py_h = sha256_hex(py_canon)
        js_h = sha256_hex(js_canon)
        if py_h != js_h:
            mismatches.append(f"{key}:py={py_h[:12]}!=js={js_h[:12]}")
        else:
            section_digests[key] = py_h

    combined_py = sha256_hex(canonical_json(py_sec))
    combined_js = sha256_hex(canonical_json(js_sec))
    ok = len(mismatches) == 0 and combined_py == combined_js
    print(
        json.dumps(
            {
                "ok": ok,
                "sections_matched": len(section_digests),
                "sections_total": len(py_sec),
                "combined_parity_sha256": combined_py,
                "mismatches": mismatches,
            },
            indent=2,
        )
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
