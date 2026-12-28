using System;
using System.Security.Cryptography;

namespace ContentGuard
{
    /// <summary>Stores a password only as a salted, deliberately slow hash.</summary>
    public static class Password
    {
        public const int MinLength = 8;
        const int Iterations = 600000;

        public static string Hash(string password)
        {
            var salt = new byte[16];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(salt);
            return Iterations + ":" + Convert.ToBase64String(salt) + ":" +
                   Convert.ToBase64String(Derive(password, salt, Iterations));
        }

        public static bool Verify(string password, string stored)
        {
            var parts = (stored ?? "").Split(':');
            if (parts.Length != 3 || !int.TryParse(parts[0], out var iterations)) return false;
            var expected = Convert.FromBase64String(parts[2]);
            var actual = Derive(password ?? "", Convert.FromBase64String(parts[1]), iterations);
            var diff = expected.Length ^ actual.Length;
            for (var i = 0; i < Math.Min(expected.Length, actual.Length); i++) diff |= expected[i] ^ actual[i];
            return diff == 0;
        }

        static byte[] Derive(string password, byte[] salt, int iterations)
        {
            using (var kdf = new Rfc2898DeriveBytes(password, salt, iterations, HashAlgorithmName.SHA256))
                return kdf.GetBytes(32);
        }
    }
}
