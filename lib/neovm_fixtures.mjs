// Pure Web-Standard JS ESM Deterministic Synthetic Calibration Fixtures for NeoVMGuard-MCP.
// Strict Cloudflare Pages Workers edge purity, zero third-party dependencies.
// All fixtures are explicitly marked synthetic_calibration_fixture: true (not live mainnet txs).

import {
  NEO_N3_GAS_CONTRACT_HASH,
  NEO_N3_ORACLE_CONTRACT_HASH,
  buildNef3ContainerHex,
  buildSingleSigVerificationScript,
  bytesToHex,
  formatUInt160FromScriptHashLE,
  hash160Bytes,
  scriptHashLEToNeoAddress
} from "./neovm_crypto.mjs";

// Deterministic synthetic 33-byte compressed pubkey (secp256r1 curve prefix 0x02, test-only synthetic scalar).
export const SYNTH_COMPRESSED_PUBKEY_HEX =
  "02a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

export const SYNTH_VERIFICATION_SCRIPT_HEX = bytesToHex(
  buildSingleSigVerificationScript(SYNTH_COMPRESSED_PUBKEY_HEX)
);

const SYNTH_SCRIPT_HASH_LE = hash160Bytes(buildSingleSigVerificationScript(SYNTH_COMPRESSED_PUBKEY_HEX));
export const SYNTH_ACCOUNT_UINT160 = formatUInt160FromScriptHashLE(SYNTH_SCRIPT_HASH_LE);
export const SYNTH_NEO_N3_ADDRESS = scriptHashLEToNeoAddress(SYNTH_SCRIPT_HASH_LE);
export const SYNTH_CONTRACT_UINT160 = "0x3a4b5c6d7e8f90112233445566778899aabbccdd";
export const SYNTH_OTHER_UINT160 = "0x11223344556677889900aabbccddeeff00112233";

// Deterministic valid NEF3 binary container (minimal NeoVM PUSH1 RET script: 0x11 0x40)
export const SYNTH_VALID_NEF_HEX = buildNef3ContainerHex({
  compiler: "neovmguard-fixture-1.0.0",
  source: "https://github.com/duongynhi000006-tech/neovmguard-mcp",
  methodTokens: [
    {
      hash: NEO_N3_GAS_CONTRACT_HASH,
      method: "transfer",
      parameters_count: 4,
      has_return_value: true,
      call_flags: 0x0f
    }
  ],
  scriptHex: "1140"
});

// Corrupted NEF3 container (bad checksum: last byte flipped)
export const SYNTH_CORRUPTED_NEF_HEX =
  SYNTH_VALID_NEF_HEX.slice(0, -2) +
  ((parseInt(SYNTH_VALID_NEF_HEX.slice(-2), 16) ^ 0xff) & 0xff).toString(16).padStart(2, "0");

export const RIPEMD160_OFFICIAL_VECTORS = [
  { input: "", expected: "9c1185a5c5e9fc54612808977ee8f548b2258d31" },
  { input: "a", expected: "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe" },
  { input: "abc", expected: "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc" },
  { input: "message digest", expected: "5d0689ef49d2fae572b881b123a85ffa21595f36" },
  { input: "abcdefghijklmnopqrstuvwxyz", expected: "f71c27109c692c1b56bbdceb5b9d2865b3708dbc" }
];

export const NEF_COMPLIANT_BUNDLE = {
  synthetic_calibration_fixture: true,
  deployer_address: SYNTH_NEO_N3_ADDRESS,
  contract_hash: SYNTH_CONTRACT_UINT160,
  nef_hex: SYNTH_VALID_NEF_HEX,
  upgrade_governance: {
    mutable_update_enabled: true,
    destroy_enabled: false,
    multisig_threshold: 3,
    timelock_blocks: 5760
  },
  manifest: {
    name: "SyntheticVaultToken",
    supportedstandards: ["NEP-17"],
    permissions: [
      { contract: NEO_N3_GAS_CONTRACT_HASH, methods: ["transfer", "balanceOf"] }
    ],
    trusts: [],
    abi: {
      methods: [
        { name: "symbol", parameters: [] },
        { name: "decimals", parameters: [] },
        { name: "totalSupply", parameters: [] },
        { name: "balanceOf", parameters: [{ name: "account", type: "Hash160" }] },
        {
          name: "transfer",
          parameters: [
            { name: "from", type: "Hash160" },
            { name: "to", type: "Hash160" },
            { name: "amount", type: "Integer" },
            { name: "data", type: "Any" }
          ]
        }
      ]
    }
  }
};

export const NEF_BROKEN_BUNDLE = {
  synthetic_calibration_fixture: true,
  deployer_address: "NBadChecksumAddress111111111111111",
  contract_hash: "0x0000000000000000000000000000000000000000",
  nef_hex: SYNTH_CORRUPTED_NEF_HEX,
  upgrade_governance: {
    mutable_update_enabled: true,
    destroy_enabled: true,
    multisig_threshold: 1,
    timelock_blocks: 0
  },
  manifest: {
    name: "BrokenWildcardContract",
    supportedstandards: ["NEP-17"],
    permissions: [{ contract: "*", methods: "*" }],
    trusts: "*",
    abi: {
      methods: [{ name: "transfer", parameters: [{ name: "to", type: "Hash160" }] }]
    }
  }
};

export const WITNESS_COMPLIANT_BUNDLE = {
  synthetic_calibration_fixture: true,
  current_block_height: 6200000,
  valid_until_block: 6200480,
  system_fee_datoshi: "15000000",
  network_fee_datoshi: "2500000",
  authorization_check: {
    check_witness_invoked: true,
    tx_sender: SYNTH_ACCOUNT_UINT160,
    from_account: SYNTH_ACCOUNT_UINT160,
    check_witness_target: SYNTH_ACCOUNT_UINT160
  },
  signers: [
    {
      account: SYNTH_ACCOUNT_UINT160,
      scope_mask: 0x11,
      scopes: ["CalledByEntry", "CustomContracts"],
      allowed_contracts: [NEO_N3_GAS_CONTRACT_HASH],
      verification_script_hex: SYNTH_VERIFICATION_SCRIPT_HEX
    }
  ]
};

export const WITNESS_BROKEN_BUNDLE = {
  synthetic_calibration_fixture: true,
  current_block_height: 6200000,
  valid_until_block: 6210000,
  system_fee_datoshi: "9900000000",
  network_fee_datoshi: "2500000",
  authorization_check: {
    check_witness_invoked: true,
    tx_sender: SYNTH_OTHER_UINT160,
    from_account: SYNTH_ACCOUNT_UINT160,
    check_witness_target: SYNTH_OTHER_UINT160
  },
  signers: [
    {
      account: SYNTH_OTHER_UINT160,
      scope_mask: 0xd0,
      scopes: ["Global", "CustomContracts", "WitnessRules"],
      allowed_contracts: ["0x0000000000000000000000000000000000000000"],
      rules: [{ action: "Allow", condition: { type: "Boolean", expression: true } }],
      verification_script_hex: SYNTH_VERIFICATION_SCRIPT_HEX
    }
  ]
};

export const ORACLE_COMPLIANT_BUNDLE = {
  synthetic_calibration_fixture: true,
  oracle: {
    verifies_oracle_caller: true,
    checked_calling_hash: NEO_N3_ORACLE_CONTRACT_HASH,
    jsonpath_filter: "$.data.usd_rate",
    gas_for_response_datoshi: "25000000",
    checks_response_code_success: true,
    expected_response_code: 0,
    validates_request_nonce: true
  },
  nep17: {
    verifies_calling_script_hash: true,
    allowed_asset_hashes: [NEO_N3_GAS_CONTRACT_HASH]
  },
  external_call: {
    target_is_native_or_pinned: false,
    call_flags: 0x05,
    mutates_state_after_external_call: false,
    has_reentrancy_storage_lock: true
  }
};

export const ORACLE_BROKEN_BUNDLE = {
  synthetic_calibration_fixture: true,
  oracle: {
    verifies_oracle_caller: false,
    checked_calling_hash: SYNTH_OTHER_UINT160,
    jsonpath_filter: "$..*",
    gas_for_response_datoshi: "5000000",
    checks_response_code_success: false,
    expected_response_code: 0x10,
    validates_request_nonce: false
  },
  nep17: {
    verifies_calling_script_hash: false,
    allowed_asset_hashes: []
  },
  external_call: {
    target_is_native_or_pinned: false,
    call_flags: 0x0f,
    mutates_state_after_external_call: true,
    has_reentrancy_storage_lock: false
  }
};

export const VULNERABLE_NEO_CONTRACT = `using Neo.SmartContract.Framework;
using Neo.SmartContract.Framework.Native;
using Neo.SmartContract.Framework.Services;

[ContractPermission("*", "*")]
public class VulnerableVaultContract : SmartContract
{
    private const string WIF_KEY = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";

    public static void Withdraw(UInt160 to, BigInteger amount)
    {
        var tx = (Transaction)Runtime.ScriptContainer;
        if (tx.Sender == to)
        {
            double gasFee = 0.05;
            Storage.Put(Storage.CurrentContext, to, amount);
            GAS.Transfer(Runtime.ExecutingScriptHash, to, amount);
        }
    }

    public static bool Transfer(UInt160 from, UInt160 to, BigInteger amount, object data)
    {
        if (!Runtime.CheckWitness(from)) return false;
        Contract.Call(to, "notify", CallFlags.All, new object[] { amount });
        return true;
    }

    public static void OnNEP17Payment(UInt160 from, BigInteger amount, object data)
    {
        var winner = Runtime.GetRandom() % 100;
        var it = Storage.Find(Storage.CurrentContext, new byte[] { 0x01 }, FindOptions.ValuesOnly);
        while (it.Next())
        {
            Runtime.Log("drain");
        }
    }

    public static void OnOracleResponse(string url, object userData, OracleResponseCode code, string result)
    {
        Oracle.Request("http://unencrypted.example/price", "$.price", "onOracleResponse", null, 10000000);
    }

    public static void Upgrade(ByteString nefFile, string manifest)
    {
        var scope = WitnessScope.Global;
        ContractManagement.Update(nefFile, manifest);
    }
}
`;

export const HARDENED_NEO_CONTRACT = `using Neo.SmartContract.Framework;
using Neo.SmartContract.Framework.Native;
using Neo.SmartContract.Framework.Services;

[ContractPermission("0xd2a4cff31913016155e38e474a2c06d08be276cf", "transfer")]
public class HardenedVaultContract : SmartContract
{
    private const byte PREFIX_BALANCE = 0x01;
    private const int MAX_ITER = 50;

    public static bool Withdraw(UInt160 owner, UInt160 to, BigInteger amount)
    {
        if (!Runtime.CheckWitness(owner)) return false;
        if (amount <= 0) return false;
        var map = new StorageMap(Storage.CurrentContext, PREFIX_BALANCE);
        map.Put(to, amount);
        bool ok = GAS.Transfer(Runtime.ExecutingScriptHash, to, amount);
        return ok;
    }

    public static bool Transfer(UInt160 from, UInt160 to, BigInteger amount, object data)
    {
        if (amount < 0) return false;
        if (!Runtime.CheckWitness(from)) return false;
        Contract.Call(to, "notify", CallFlags.ReadOnly, new object[] { amount });
        return true;
    }

    public static void OnNEP17Payment(UInt160 from, BigInteger amount, object data)
    {
        if (Runtime.CallingScriptHash != GAS.Hash) throw new Exception("Unauthorized asset");
        var it = Storage.Find(Storage.CurrentContext, new byte[] { PREFIX_BALANCE }, FindOptions.ValuesOnly);
        int count = 0;
        while (it.Next())
        {
            count++;
            if (count >= MAX_ITER) break;
        }
    }

    public static void OnOracleResponse(string url, object userData, OracleResponseCode code, string result)
    {
        if (Runtime.CallingScriptHash != Oracle.Hash) throw new Exception("Unauthorized caller");
        if (code != OracleResponseCode.Success) throw new Exception("Oracle failed");
        Oracle.Request("https://api.example.org/v1/rate", "$.rate", "onOracleResponse", userData, 25000000);
    }

    public static void Upgrade(UInt160 committee, ByteString nefFile, string manifest)
    {
        if (!Runtime.CheckWitness(committee)) throw new Exception("Unauthorized");
        var scope = WitnessScope.CalledByEntry;
        ContractManagement.Update(nefFile, manifest);
    }
}
`;

export const COMMENT_TRAP_NEO_CONTRACT = `// [ContractPermission("*", "*")]
// WitnessScope.Global
/*
 * GAS.Transfer(Runtime.ExecutingScriptHash, to, amount);
 * ContractManagement.Update(nefFile, manifest);
 * Oracle.Request("http://trap.example", "$.x", "cb", null, 1);
 * Contract.Call(to, "x", CallFlags.All, null);
 * double gasFee = 0.5;
 * var x = Runtime.GetRandom() % 10;
 * tx.Sender == owner;
 * WIF_KEY = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
 */
# Python comment: Storage.Put(Storage.CurrentContext, from, amount)
"""
Python docstring trap:
public static void OnNEP17Payment(UInt160 from, BigInteger amount, object data) {}
public static void OnOracleResponse(string url, object userData, OracleResponseCode code, string result) {}
public static void Withdraw(UInt160 to, BigInteger amount) {}
public static bool Transfer(UInt160 from, UInt160 to, BigInteger amount, object data) {}
"""
public class CommentSafeContract : SmartContract
{
    public static int Version() { return 1; }
}
`;
