using Neo.SmartContract.Framework;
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
