"""Pure Python 3.10+ stdlib Unittest Suite for NeoVMGuard-MCP v1.0.0 (14 Tests).

Zero third-party dependencies, zero bare assert statements, -O -B -W error clean.
"""

from __future__ import annotations

import json
import pathlib
import sys
import unittest

STAGE_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(STAGE_ROOT / "python"))

import neovm_crypto as nc
import neovm_engine as ne
import verify_cross_engine_parity as vcp

PUBKEY_HEX = "02a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"


class NeoVMGuardPythonTests(unittest.TestCase):
    def test_01_ripemd160_official_vectors(self) -> None:
        vectors = [
            ("", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
            ("a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
            ("abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
            ("message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
            ("abcdefghijklmnopqrstuvwxyz", "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"),
        ]
        for msg, expected in vectors:
            self.assertEqual(nc.ripemd160_hex(msg), expected)

    def test_02_interop_syscall_hashes(self) -> None:
        self.assertEqual(nc.compute_interop_hash_hex("System.Crypto.CheckSig"), "56e7b327")
        self.assertEqual(nc.compute_interop_hash_hex("System.Runtime.CheckWitness"), "f827ec8c")
        self.assertEqual(nc.compute_interop_hash_hex("System.Contract.Call"), "627d5b52")

    def test_03_base58check_n3_address_roundtrip_and_tamper(self) -> None:
        vs = nc.build_single_sig_verification_script(PUBKEY_HEX)
        sh_le = nc.hash160_bytes(vs)
        addr = nc.script_hash_le_to_neo_address(sh_le)
        self.assertTrue(addr.startswith("N"))
        dec = nc.decode_neo_address(addr)
        self.assertTrue(dec["valid"])
        self.assertEqual(dec["version"], 0x35)
        self.assertEqual(dec["script_hash_uint160"], nc.format_uint160_from_script_hash_le(sh_le))

        tampered = addr[:-1] + ("B" if addr[-1] == "A" else "A")
        bad = nc.decode_neo_address(tampered)
        self.assertFalse(bad["valid"])
        self.assertFalse(bad["checksum_valid"])

    def test_04_nef3_container_build_and_verify(self) -> None:
        nef_hex = nc.build_nef3_container_hex(
            script_hex="1140",
            compiler="neovmguard-fixture-1.0.0",
            source="https://github.com/duongynhi000006-tech/neovmguard-mcp",
            method_tokens=[
                {
                    "hash": nc.NEO_N3_GAS_CONTRACT_HASH,
                    "method": "transfer",
                    "parameters_count": 4,
                    "has_return_value": True,
                    "call_flags": 0x0F,
                }
            ],
        )
        res = nc.verify_nef3_container_hex(nef_hex)
        self.assertTrue(res["valid"])
        self.assertEqual(res["magic_hex"], "0x3346454e")
        self.assertEqual(res["script_bytes"], 2)

        corrupted = nef_hex[:-2] + f"{(int(nef_hex[-2:], 16) ^ 0xFF):02x}"
        bad = nc.verify_nef3_container_hex(corrupted)
        self.assertFalse(bad["valid"])
        self.assertEqual(bad["error"], "NEF_CHECKSUM_MISMATCH")

    def test_05_nef_engine_compliant_and_broken(self) -> None:
        bundles = json.loads((STAGE_ROOT / "fixtures" / "nef_manifest_bundles.json").read_text(encoding="utf-8"))
        ok = ne.verify_nef_and_manifest(bundles["compliant"])
        self.assertTrue(ok["passed"])
        self.assertEqual(ok["score"], 100)

        bad = ne.verify_nef_and_manifest(bundles["broken"])
        self.assertFalse(bad["passed"])
        self.assertEqual(bad["finding_count"], 6)
        self.assertEqual(bad["score"], 0)
        self.assertEqual([f["rule_id"] for f in bad["findings"]], ["NEF-01", "NEF-02", "NEF-03", "NEF-04", "NEF-05", "NEF-06"])

    def test_06_witness_engine_compliant_and_broken(self) -> None:
        bundles = json.loads((STAGE_ROOT / "fixtures" / "witness_tx_bundles.json").read_text(encoding="utf-8"))
        ok = ne.verify_witness_and_transaction(bundles["compliant"])
        self.assertTrue(ok["passed"])
        self.assertEqual(ok["score"], 100)

        bad = ne.verify_witness_and_transaction(bundles["broken"])
        self.assertFalse(bad["passed"])
        self.assertEqual(bad["finding_count"], 6)
        self.assertEqual(bad["score"], 0)
        self.assertEqual([f["rule_id"] for f in bad["findings"]], ["WIT-01", "WIT-02", "WIT-03", "WIT-04", "WIT-05", "WIT-06"])

    def test_07_oracle_nep17_engine_compliant_and_broken(self) -> None:
        bundles = json.loads((STAGE_ROOT / "fixtures" / "oracle_nep17_bundles.json").read_text(encoding="utf-8"))
        ok = ne.verify_oracle_and_nep17(bundles["compliant"])
        self.assertTrue(ok["passed"])
        self.assertEqual(ok["score"], 100)

        bad = ne.verify_oracle_and_nep17(bundles["broken"])
        self.assertFalse(bad["passed"])
        self.assertEqual(bad["finding_count"], 6)
        self.assertEqual(bad["score"], 0)
        self.assertEqual([f["rule_id"] for f in bad["findings"]], ["ORA-01", "ORA-02", "ORA-03", "ORA-04", "ORA-05", "ORA-06"])

    def test_08_static_code_vulnerable_all_16(self) -> None:
        src = (STAGE_ROOT / "fixtures" / "vulnerable_neo_contract.cs").read_text(encoding="utf-8")
        rep = ne.audit_neo_contract_source(src, "vulnerable_neo_contract.cs")
        self.assertFalse(rep["passed"])
        self.assertEqual(rep["finding_count"], 16)
        self.assertEqual(rep["score"], 0)

    def test_09_static_code_hardened_zero_findings(self) -> None:
        src = (STAGE_ROOT / "fixtures" / "hardened_neo_contract.cs").read_text(encoding="utf-8")
        rep = ne.audit_neo_contract_source(src, "hardened_neo_contract.cs")
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["finding_count"], 0)
        self.assertEqual(rep["score"], 100)

    def test_10_comment_and_docstring_trap_zero_fp(self) -> None:
        trap = (
            '// WitnessScope.Global\n'
            '/* ContractManagement.Update(a, b); CallFlags.All; Oracle.Request("http://x") */\n'
            '# Storage.Put(Storage.CurrentContext, from, amount)\n'
            '"""\n'
            'def on_nep17_payment(a, b, c): pass\n'
            'def on_oracle_response(a, b, c, d): pass\n'
            '"""\n'
            'public class Clean { public static int Ok() { return 1; } }\n'
        )
        rep = ne.audit_neo_contract_source(trap, "trap.cs")
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["finding_count"], 0)

    def test_11_sarif_210_schema_structure(self) -> None:
        src = (STAGE_ROOT / "fixtures" / "vulnerable_neo_contract.cs").read_text(encoding="utf-8")
        sarif = ne.to_sarif(ne.audit_neo_contract_source(src, "vulnerable_neo_contract.cs"))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 16)
        self.assertEqual(len(sarif["runs"][0]["results"]), 16)

    def test_12_rules_catalog_34_exact(self) -> None:
        cat = ne.get_rules_catalog()
        self.assertEqual(cat["total_rules"], 34)
        self.assertEqual(cat["breakdown"], {"nef": 6, "witness": 6, "oracle_nep17": 6, "static_code": 16})

    def test_13_merkle_root_domain_separation(self) -> None:
        r1 = nc.merkle_root_from_canonical_items([{"a": 1}, {"b": 2}])
        r2 = nc.merkle_root_from_canonical_items([{"a": 1}, {"b": 2}])
        r3 = nc.merkle_root_from_canonical_items([{"b": 2}, {"a": 1}])
        self.assertEqual(r1, r2)
        self.assertNotEqual(r1, r3)
        self.assertEqual(len(r1), 64)

    def test_14_python_sections_deterministic_digest(self) -> None:
        s1 = vcp.compute_python_sections()
        s2 = vcp.compute_python_sections()
        self.assertEqual(len(s1), 12)
        self.assertEqual(nc.canonical_json(s1), nc.canonical_json(s2))


if __name__ == "__main__":
    unittest.main()
