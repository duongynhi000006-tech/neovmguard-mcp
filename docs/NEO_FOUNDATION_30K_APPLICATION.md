# Neo Foundation General Grants Application - NeoVMGuard-MCP v1.0.0

- **Target Program**: Neo Foundation - General Grants Program (`https://neo.org/eco#general-grants`)
- **Direct Intake Channel**: `grants@neo.org` (zero-wall email submission per official Neo Eco Support guidelines; typical response SLA: 1 month)
- **Funding Request**: **`$30,000 USD`** over **6 months** (3 verifiable milestones of `$10,000` each) | **Modular Pilot Option**: **`$15,000 USD`** over **3 months** (Phase 1 Core NEF3 + CI SARIF + Neo-Express Replay)
- **License & Commercial Terms**: `MIT` open source, `0%` equity, `$0` upfront, `$0` prior grant funding
- **Live Prototype**: `https://neovmguard-mcp.pages.dev` (`GET /health`, `POST /mcp`, `/.well-known/mcp/server-card.json`)
- **Public Repository**: `https://github.com/duongynhi000006-tech/neovmguard-mcp`
- **Executive 1-Page PDF**: `public/NeoVMGuard_MCP_Neo_Foundation_30k_Proposal.pdf`

---

## 1. Team Introduction

- **Team Name**: NeoVMGuard Security Engineering (Independent Solo Maintainer)
- **Applicant / Principal Engineer**: Nguyen Quang Huy (`duongynhi000005@gmail.com`)
- **Location**: Vietnam
- **GitHub Organization / Repository**: `https://github.com/duongynhi000006-tech/neovmguard-mcp`
- **Legal Entity Information**: Individual independent developer (legal entity explicitly optional under Neo General Grants application requirements; ready to execute standard milestone grant agreement and identity verification upon approval).
- **Team Composition**: 1 full-time principal security and protocol tooling engineer responsible for architecture, dual-runtime JS/Python cryptography, Neo N3 static analysis, Neo-Express devnet replay testing, documentation, and 12+ months of maintenance.
- **Related Experience**: Applied cryptography (FIPS 180-4 SHA-256, ISO RIPEMD-160, Base58Check, binary container parsers, Merkle proofs), static code analysis emitting OASIS SARIF `2.1.0`, zero-dependency Cloudflare Pages edge MCP servers, and deterministic dual-runtime verification harnesses.

---

## 2. Project Introduction

### 2.1 Overview & Use Cases
**NeoVMGuard-MCP** is an open-source, zero-dependency, offline-first security verifier, GitHub Actions OASIS SARIF `2.1.0` CI engine, and stateless MCP server engineered exclusively for **Neo N3**:

1. **Pre-Deployment NEF3 & Manifest Auditing (`NEF-01..06`)**: Validates Neo N3 Base58Check (`0x35`) addresses, NEF3 binary container magic (`0x3346454E`) and trailing 4-byte Hash256 checksums, blocks wildcard manifest permissions (`contract="*"`, `methods="*"`) and wildcard `trusts="*"`, enforces multisig + timelock governance on mutable `ContractManagement.Update/Destroy`, and checks `NEP-17` ABI method parity.
2. **Pre-Broadcast dBFT 2.0 Transaction & WitnessScope Guard (`WIT-01..06`)**: Rejects wallet-draining `WitnessScope.Global` (`0x80`) signers, empty or zero-hash `CustomContracts`/`CustomGroups` allowlists, unsafe `BigInt` GAS datoshi fees or `validUntilBlock > 5760`, `tx.Sender` authority confusion vs `Runtime.CheckWitness(from)`, unconditional `WitnessRules` `Allow Boolean(true)` rules, and `CheckSig` verification script Hash160 mismatches.
3. **Built-in Oracle & NEP-17 Callback Protection (`ORA-01..06`)**: Enforces `Runtime.CallingScriptHash == OracleContract.Hash` (`0xfe924b7cfe89ddd271abaf7210a80a7e11178758`), bounded JSONPath filters and `>= 0.1 GAS` (`10,000,000` datoshi) response fees, `OracleResponseCode.Success` (`0x00`) plus single-use replay nonces, `onNEP17Payment` asset allowlists, least-privilege `CallFlags`, and storage reentrancy locks.
4. **Cross-Language Smart Contract Static Auditor (`NEO-01..16`)**: Comment-stripped (`//`, `/* */`, `#`, Python docstrings; `0` false positives) polyglot scanner covering C# (`neo-devpack-dotnet`), Python (`neo3-boa`), Go (`neo-go`), and TypeScript (`neon-js`) contracts, emitting native **OASIS SARIF `2.1.0`** for GitHub Code Scanning and IDE diagnostics.

### 2.2 Importance to the Neo Ecosystem
Neo N3 uniquely supports smart contracts in multiple mainstream languages alongside native on-chain Oracle services, flexible witness scopes, and native GAS/NEO contracts. However, high-impact vulnerability classes-such as forgetting `Runtime.CallingScriptHash == Oracle.Hash` inside `onOracleResponse`, omitting `CallingScriptHash` asset checks inside `onNEP17Payment`, accepting negative `BigInteger` amounts in `NEP-17` `Transfer`, or signing transactions with `WitnessScope.Global`-recur across all Neo N3 languages. NeoVMGuard-MCP directly addresses four **High-Priority** Neo Foundation General Grants areas (`Developer Environments`, `Node API Service`, `Smart Contract Library`, and `Oracle Solution`).

### 2.3 Differentiation vs Existing Neo Ecosystem Projects
Existing official and community projects (`neo-devpack-dotnet`, `neo3-boa`, `neow3j`, `neo-go`, `neo-express`, `neon-js`) focus on compilation, node execution, local private chains, and SDK RPC calls. None provide a unified, zero-dependency, cross-language **security verification gate** that simultaneously validates NEF3 binary checksums, manifest wildcards, dBFT 2.0 `WitnessScope` signers, Built-in Oracle callbacks, and C#/Boa/Go/TS source code with bit-exact JS + Python engines, OASIS SARIF `2.1.0` CI reporting, and an AI-agent-ready stateless MCP interface. NeoVMGuard-MCP complements those compilers directly in CI pipelines and local dev workflows without replacing them.

### 2.4 Motivation
Building a working v1.0.0 prototype upfront (34 deterministic rules, real SHA-256 + RIPEMD-160 + Base58Check `0x35` + NEF3 `0x3346454E` verification, dual-runtime JS/Python parity, and stateless Cloudflare Pages MCP deployment) demonstrates immediate technical commitment and zero vaporware risk. All v1.0.0 calibration bundles are transparently flagged `synthetic_calibration_fixture: true` (`network_calls: 0`, `live_mainnet_broadcast: false`).

### 2.5 Anticipated Challenges, Technical Risks & Mitigations
1. **Cross-Language False Positives (C# / Python-Boa / Go / TS)**: Regex-only linters suffer false positives on comments, docstrings, and multi-line contract attributes. *Mitigation*: v1.0.0 ships a deterministic polyglot comment/docstring stripper verified at `0` false positives on comment-trap fixtures; M1 expands to structured NeoVM bytecode disassembly + language-aware AST checks targeting `>= 95%` recall and `< 2%` FP across 25 public Neo N3 repositories.
2. **Neo N3 Protocol & Hardfork Evolution**: Future Neo N3 hardforks may introduce new interop syscalls or manifest fields. *Mitigation*: Interop syscall hashes (`SHA256(name)[0..4]`) and native contract constants are table-driven and dynamically computed, allowing 1-file updates against Neo core releases.
3. **Long-Term Hosting & Maintenance Cost**: Centralized scanners often shut down after grant funds end. *Mitigation*: Zero third-party runtime dependencies + stateless Cloudflare Pages hosting keeps operational cost at `$0/month`, enabling sustainable maintenance for 12+ months post-grant.

---

## 3. Project Roadmap, Verifiable Deliverables & Budget

### 3.1 Full 6-Month Track (`$30,000 USD`, 3 Milestones)

| Milestone | Timeline | Budget | Verifiable Deliverables |
| :--- | :--- | :---: | :--- |
| **M1: NeoVM Bytecode Disassembler & Extended Polyglot SARIF CI** | Months 1-2 | **$10,000** | Zero-dep NEF3 NeoVM opcode disassembler (SYSCALL whitelist, CALLT validation, stack-depth check), 10 additional cross-language AST rules (`NEO-17..26`, total 44 rules), reusable GitHub Actions OASIS SARIF `2.1.0` workflow, bit-exact JS/Python test vectors. |
| **M2: Neo-Express Local Devnet Replay Harness & 25-Repo Empirical Audit** | Months 3-4 | **$10,000** | Deterministic Neo-Express local devnet replay suite reproducing `WitnessScope.Global`, `onOracleResponse`, `onNEP17Payment`, and negative-transfer exploits end-to-end; public empirical security benchmark across 25 open-source Neo N3 repositories (`>= 95%` recall, `< 2%` FP) + responsible upstream fix PRs. |
| **M3: Hardened Contract Templates, Node RPC Guard & Public Package Release** | Months 5-6 | **$10,000** | MIT-licensed hardened `NEP-17`, `NEP-11`, and Built-in Oracle reference templates (C# `neo-devpack-dotnet` & Python `neo3-boa`), lightweight Node RPC pre-broadcast `WitnessScope`/fee policy middleware, zero-telemetry npm & PyPI CLI releases, and complete developer documentation. |
| **Total (Full Track)** | **6 Months** | **$30,000** | **100% MIT Open Source, 0% Equity, $0/mo Ops** |

### 3.2 Modular Phase-1 Pilot Option (`$15,000 USD` / 3 Months)
If the Neo Foundation Grants Committee prefers a smaller initial pilot before full commitment, **Phase-1 Pilot (`$15,000 USD`, 3 months)** delivers M1 in full plus a 10-repository Neo-Express empirical benchmark and hardened NEP-17/Oracle starter templates, providing verifiable traction before evaluating M2-M3.

### 3.3 Longer-Term Sustainability & Ecosystem Priorities
Post-grant, NeoVMGuard-MCP remains 100% free and MIT-licensed as a Neo N3 public good (`$0/month` stateless edge hosting, zero dependencies to rot). Ongoing sustainability is anchored by automated CI checks tracking Neo N3 core releases (`neo`, `neo-vm`, `neo3-boa`, `neo-go`), community rule contributions, and optional enterprise/dApp custom-rule advisory.

---

## 4. Direct Submission Email Template (`grants@neo.org`)

- **To**: `grants@neo.org`
- **Subject**: `Neo General Grants Application - NeoVMGuard-MCP ($30,000 USD / 6 Months | $15,000 3-Month Pilot Option) - Nguyen Quang Huy`
- **Attachment**: `NeoVMGuard_MCP_Neo_Foundation_30k_Proposal.pdf`
- **Body**: Concise executive summary referencing live prototype (`https://neovmguard-mcp.pages.dev`), MIT GitHub repository (`https://github.com/duongynhi000006-tech/neovmguard-mcp`), all three required application sections (Team Introduction, Project Introduction, Project Roadmap & Budget), and readiness for Grants Committee technical review.
