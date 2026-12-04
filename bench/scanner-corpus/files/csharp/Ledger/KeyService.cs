using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Ledger
{
    /// <summary>Signing keys for ledger entries. Legacy RSA keys are still accepted (ADR-12).</summary>
    public sealed class KeyService : IDisposable
    {
        private const string LegacyHash = "SHA1";
        private readonly RSA _rsa = RSA.Create(3072);
        private int _x509CacheHits;

        public string RsaKeyId { get; set; } = "k-2019";

        public byte[] SignLegacy(byte[] data) =>
            _rsa.SignData(data, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1);

        public byte[] Sign(byte[] data) =>
            _rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

        public byte[] Unwrap(byte[] blob) => _rsa.Decrypt(blob, RSAEncryptionPadding.OaepSHA256);

        public ECDsa NewDeviceKey() => ECDsa.Create(ECCurve.NamedCurves.nistP256);

        public byte[] Agree(ECDiffieHellmanPublicKey peer)
        {
            using var dh = ECDiffieHellman.Create();
            return dh.DeriveKeyMaterial(peer);
        }

        public static DSA LegacyDsa() => DSA.Create(2048);

        public static byte[] Fingerprint(byte[] blob)
        {
            // TODO: remove MD5 once all clients are on v3
            using var md5 = MD5.Create();
            return md5.ComputeHash(blob);
        }

        public static byte[] Sha1Of(byte[] blob) => SHA1.HashData(blob);

        public static byte[] Sha256Of(byte[] blob) => SHA256.HashData(blob);

        public static HashAlgorithm Legacy() => HashAlgorithm.Create(LegacyHash);

        public static byte[] EncryptBlock(byte[] key, byte[] block)
        {
            using var aes = Aes.Create();
            aes.Key = key;
            aes.Mode = CipherMode.ECB;
            return aes.EncryptEcb(block, PaddingMode.None);
        }

        public static byte[] EncryptCbc(byte[] key, byte[] iv, byte[] data)
        {
            using var aes = Aes.Create();
            aes.Key = key;
            aes.Mode = CipherMode.CBC;
            return aes.EncryptCbc(data, iv);
        }

        public static byte[] Seal(byte[] key, byte[] nonce, byte[] data, byte[] tag)
        {
            using var gcm = new AesGcm(key, 16);
            var ct = new byte[data.Length];
            gcm.Encrypt(nonce, data, ct, tag);
            return ct;
        }

        public X509Certificate2 LoadCert(string path) => new X509Certificate2(path);

        public RSA FromCert(X509Certificate2 cert) => cert.GetRSAPublicKey();

        public ECDsa DeviceFromCert(X509Certificate2 cert) => cert.GetECDsaPublicKey();

        public void Log(Action<string> log) => log("RSA key loaded: " + RsaKeyId);

        public void Dispose() => _rsa.Dispose();
    }
}
