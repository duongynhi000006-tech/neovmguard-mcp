# NeoVMGuard-MCP v1.0.0

Offline-first **Neo N3** security verifier, OASIS SARIF `2.1.0` CI engine, and stateless Cloudflare Pages **Model Context Protocol (MCP)** server (`MIT`, `0` runtime dependencies, bit-exact dual-runtime JS ESM + Python 3.10+ stdlib).

- **Live Prototype**: `https://neovmguard-mcp.pages.dev` (`GET /health`, `POST /mcp`, `/.well-known/mcp/server-card.json`)
- **1-Page Executive Proposal PDF**: [`public/NeoVMGuard_MCP_Neo_Foundation_30k_Proposal.pdf`](public/NeoVMGuard_MCP_Neo_Foundation_30k_Proposal.pdf)
- **Target Program**: Neo Foundation General Grants Program (`https://neo.org/eco#general-grants`, `$30,000 USD` / 6 Months | `$15,000 USD` 3-Month Pilot Option, `0%` equity)
- **Applicant**: Nguyen Quang Huy (`duongynhi000005@gmail.com`, Vietnam, independent security engineer)

## Why NeoVMGuard-MCP?

Existing Neo N3 compilers (`neo-devpack-dotnet`, `neo3-boa`, `neow3j`, `neo-go`) compile high-level contract code into NEF3 bytecode and JSON manifests, yet none provide a unified cross-language security gate before deployment or transaction broadcast. **NeoVMGuard-MCP** fills that gap across four High-Priority Neo Foundation General Grants tracks:

1. **Developer Environments**: Zero-dependency CLI + OASIS SARIF `2.1.0` static code gate for C# (`neo-devpack-dotnet`), Python (`neo3-boa`), Go (`neo-go`), and TypeScript (`neon-js`).
2. **Node API Service**: Pre-broadcast `WitnessScope`, `BigInt` GAS datoshi fee, and `validUntilBlock` (`<= 5760`) signer verifier.
3. **Smart Contract Library**: Deterministic `NEF3` container (`0x3346454E`) + manifest permission/trusts + `NEP-17` ABI & negative-amount guard.
4. **Built-in Oracle Solution**: Enforces `CallingScriptHash == OracleContract.Hash` (`0xfe924b7cfe89ddd271abaf7210a80a7e11178758`), bounded JSONPath, `>= 0.1 GAS` response fee, `OracleResponseCode.Success` (`0x00`), and replay nonce validation.

## 34 Deterministic Rules (`6 + 6 + 6 + 16`)

| Engine / Tool | Rule IDs | Count | Verified Neo N3 Protocol Invariants |
| :--- | :--- | :---: | :--- |
| `verify_neo_nef_manifest` | `NEF-01..06` | 6 | Base58Check `0x35` address, NEF3 `0x3346454E` magic & Hash256 checksum, wildcard permissions/trusts, update quorum, NEP-17 ABI parity |
| `verify_neo_witness_tx` | `WIT-01..06` | 6 | `WitnessScope.Global` (`0x80`), CustomContracts/Groups allowlists, `BigInt` GAS datoshi & `validUntilBlock <= 5760`, `CheckWitness` binding, `CheckSig` Hash160 |
| `verify_neo_oracle_nep17` | `ORA-01..06` | 6 | `CallingScriptHash == OracleContract.Hash`, bounded JSONPath & `>= 0.1 GAS`, `OracleResponseCode.Success`/nonce, `onNEP17Payment` allowlist, `CallFlags`, reentrancy |
| `audit_neo_contract_source` | `NEO-01..16` | 16 | Comment-stripped (`//`, `/* */`, `#`, docstrings; `0 FP`) polyglot static scanner emitting OASIS SARIF `2.1.0` |
| `list_neovmguard_rules` | Catalog | 34 | Returns all 34 rules, Neo N3 native contract hashes, and live-computed Interop Syscall hashes |

## Quick Start (Offline Verification)

```bash
# Run CLI self-test & SHA256SUMS stage verification (0 network calls)
node bin/neovmguard_cli.mjs --self-test
node bin/neovmguard_cli.mjs --verify-stage

# Audit C# / Boa / Go / TS contract and emit OASIS SARIF 2.1.0
node bin/neovmguard_cli.mjs --audit-code fixtures/vulnerable_neo_contract.cs --sarif

# Run full Node test suite & pure-Python stdlib parity suite
node --test tests/test_neovmguard_suite.mjs
python3 -O -B -W error -m unittest discover -s tests -p "test_*.py" -v
python3 -O -B -W error python/verify_cross_engine_parity.py
```

## Honest Synthetic Calibration Provenance

All v1.0.0 test fixtures and demonstration bundles are explicitly labeled `synthetic_calibration_fixture: true` (`network_calls: 0`, `live_mainnet_broadcast: false`). NeoVMGuard-MCP is a newly launched v1.0.0 open-source project (`$0` prior grant funding) ready for Neo Foundation General Grants Milestone 1-3 expansion.

## License

MIT License. Copyright (c) 2027 Nguyen Quang Huy.
