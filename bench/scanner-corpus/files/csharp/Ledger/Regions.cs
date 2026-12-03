using System.Collections.Generic;

namespace Ledger.Geo
{
    // Sales regions. "RSA" is the Republic of South Africa, not the algorithm.
    public sealed class RSA
    {
        public static RSA Create() => new RSA();
        public string Code => "ZA";
    }

    public static class Regions
    {
        public static IReadOnlyList<string> All() => new[] { "RSA", "DSA", "EU" };

        public static string Primary() => RSA.Create().Code;
    }
}
