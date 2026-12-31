using Neo.SmartContract.Framework;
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
