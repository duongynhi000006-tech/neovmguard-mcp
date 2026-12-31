# NeoVMGuard-MCP v1.0.0 - Threat Model & Neo N3 Protocol Specification

## 1. Scope & Trust Boundaries

NeoVMGuard-MCP operates strictly offline and deterministically (`network_calls: 0`, `live_mainnet_broadcast: false`) across two execution environments:

1. **Stateless Edge Runtime (`functions/health.js`, `functions/mcp.js`, `lib/neovm_*.mjs`)**: Pure Web-Standard JavaScript ESM with zero `node:` imports and zero `Buffer` references. Enforces a `65,536`-byte body ceiling (`HTTP 413`), strict JSON-RPC `2.0` request validation (`HTTP 400`), fail-closed CSP (`default-src 'none'`), and zero browser `<script>` execution on static assets.
2. **Local CLI & Python Mirror (`bin/neovmguard_cli.mjs`, `python/neovm_*.py`)**: Enforces hardcoded pre-import SHA-256 pins (`O_NOFOLLOW` + POSIX non-world-writable + symlink rejection) on all companion modules before dynamic import, blocks `15` paid-GPU cloud credential environment variables, and validates `--out-json` paths upfront before `--version` or any file write.

## 2. Neo N3 Cryptographic & Binary Primitives

- **FIPS 180-4 SHA-256 & ISO/IEC 10118-3 RIPEMD-160**: Implemented from first principles in both pure Web-Standard JS and pure Python 3.10+ stdlib (avoiding OpenSSL 3 legacy provider failures on RIPEMD-160).
- **Hash160 & Hash256**: `Hash160(x) = RIPEMD160(SHA256(x))` (20-byte little-endian Neo N3 script hash) and `Hash256(x) = SHA256(SHA256(x))` (32-byte double-SHA-256 checksum digest).
- **Neo N3 Base58Check Address (`version = 0x35`)**: `Base58(0x35 || scriptHash_LE_20B || Hash256(0x35 || scriptHash_LE_20B)[0..4])`. All valid Neo N3 standard addresses begin with `N` and decode to 25 bytes.
- **Interop Service Syscall Hash**: `SHA256(UTF8(serviceName))[0..4]` (e.g., `System.Crypto.CheckSig = 56e7b327`, `System.Runtime.CheckWitness = f827ec8c`, `System.Contract.Call = 627d5b52`).
- **Single-Sig Verification Script**: `0x0c 0x21 <33-byte compressed EC pubkey> 0x41 0x56 0xe7 0xb3 0x27`. Its `Hash160` defines the canonical `UInt160` account hash.
- **NEF3 Binary Container (`0x3346454E`)**:
  - `magic` (4B LE = `0x3346454E`, ASCII `"NEF3"`)
  - `compiler` (64B UTF-8 zero-padded)
  - `source` (varbytes <= 256B)
  - `reserve1` (1B = `0x00`)
  - `methodTokens` (vararray <= 128 items, each 20B hash + method varbytes + 2B params + 1B hasReturn + 1B callFlags)
  - `reserve2` (2B = `0x0000`)
  - `script` (non-empty NeoVM bytecode varbytes)
  - `checksum` (4B trailing `Hash256(body)[0..4]`)

## 3. Complete 34-Rule Catalog (`6 + 6 + 6 + 16`)

### 3.1 NEF3 Container & Manifest Rules (`NEF-01..06`, Total Penalty = 100)
- `NEF-01` (CRITICAL, -20): Invalid Neo N3 Base58Check (`0x35`) address or zero/malformed `UInt160` contract hash.
- `NEF-02` (CRITICAL, -20): Invalid NEF3 container magic (`0x3346454E`), empty script, malformed reserves, or `Hash256` checksum mismatch.
- `NEF-03` (CRITICAL, -20): Over-permissive manifest wildcard permission (`contract: "*"` and `methods: "*"`).
- `NEF-04` (HIGH, -15): Unrestricted manifest `trusts: "*"` wildcard.
- `NEF-05` (HIGH, -15): Mutable `ContractManagement.Update/Destroy` without `>= 2-of-N` multisig threshold and `>= 240`-block (`~1h`) timelock.
- `NEF-06` (MEDIUM, -10): Empty `supportedstandards` or incomplete `NEP-17` ABI (`symbol`, `decimals`, `totalSupply`, `balanceOf`, 4-arg `transfer`).

### 3.2 WitnessScope & dBFT 2.0 Signer Rules (`WIT-01..06`, Total Penalty = 100)
- `WIT-01` (CRITICAL, -25): Unconstrained `WitnessScope.Global` (`0x80`) signer.
- `WIT-02` (HIGH, -15): `CustomContracts` (`0x10`) or `CustomGroups` (`0x20`) with empty allowlist or zero/invalid entries.
- `WIT-03` (HIGH, -15): `BigInt` GAS `systemFee` (`> 20 GAS` or `<= 0`), `networkFee` (`> 1 GAS` or `<= 0`), or `validUntilBlock - currentHeight > 5760`.
- `WIT-04` (CRITICAL, -20): `CheckWitness` omitted or bound to `tx.Sender` instead of explicit `from` account.
- `WIT-05` (HIGH, -15): `WitnessRules` (`0x40`) empty or containing unconditional `Allow Boolean(true)`.
- `WIT-06` (MEDIUM, -10): Verification script `Hash160` does not match declared signer `account` `UInt160`.

### 3.3 Built-in Oracle & NEP-17 Callback Rules (`ORA-01..06`, Total Penalty = 100)
- `ORA-01` (CRITICAL, -25): `onOracleResponse` fails to verify `CallingScriptHash == OracleContract.Hash` (`0xfe924b7cfe89ddd271abaf7210a80a7e11178758`).
- `ORA-02` (HIGH, -15): Oracle `JSONPath` filter missing/unbounded (`..` or `*` or `>128` chars) or `gasForResponse < 10,000,000` datoshi (`0.1 GAS`).
- `ORA-03` (HIGH, -15): Oracle callback omits `OracleResponseCode.Success` (`0x00`) or single-use request nonce validation.
- `ORA-04` (CRITICAL, -20): `onNEP17Payment` omits `CallingScriptHash` verification against vetted NEP-17 asset hashes.
- `ORA-05` (HIGH, -15): Untrusted external `Contract.Call` passed `CallFlags.All` (`0x0f`).
- `ORA-06` (MEDIUM, -10): State mutated after external `Contract.Call` without a storage reentrancy lock.

### 3.4 Polyglot Static Contract Rules (`NEO-01..16`, Total Penalty = 100, OASIS SARIF 2.1.0)
- `NEO-01`..`NEO-16` cover `WitnessScope.Global`, missing `CheckWitness` on privileged entrypoints, unauthenticated `onNEP17Payment` / `onOracleResponse`, `CallFlags.All`, unprotected `ContractManagement.Update/Destroy`, wildcard `[ContractPermission("*","*")]`, unbounded `Storage.Find` loops, `Runtime.GetRandom/Time %` misuse, missing negative-amount guard in `NEP-17 Transfer`, `tx.Sender` authority checks, unprefixed `Storage.Put` keys, plaintext `http://` Oracle URLs, hardcoded Neo WIF keys, floating-point GAS math, and discarded `Transfer` boolean return values.

## 4. Custody Receipt & Provenance

Every verification report emits a deterministic binary Merkle root (`0x00` leaf prefix, `0x01` internal node prefix, SHA-256) and explicit `provenance: { synthetic_calibration_fixture: true, network_calls: 0, live_mainnet_broadcast: false }`.
