using System;
using System.IdentityModel.Tokens.Jwt;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace Ledger
{
    public sealed class TokenService
    {
        private readonly RsaSecurityKey _key;
        private readonly SymmetricSecurityKey _internalKey;

        public TokenService(RSA rsa, byte[] internalSecret)
        {
            _key = new RsaSecurityKey(rsa);
            _internalKey = new SymmetricSecurityKey(internalSecret);
        }

        public string Issue(string subject)
        {
            var creds = new SigningCredentials(_key, SecurityAlgorithms.RsaSha256);
            var token = new JwtSecurityToken(issuer: "ledger", audience: "api", signingCredentials: creds);
            return new JwtSecurityTokenHandler().WriteToken(token);
        }

        public string IssueInternal(string subject)
        {
            var creds = new SigningCredentials(_internalKey, SecurityAlgorithms.HmacSha256);
            var token = new JwtSecurityToken(issuer: "ledger", signingCredentials: creds);
            return Encoding.UTF8.GetString(Encoding.UTF8.GetBytes(token.RawData ?? subject));
        }

        public TokenValidationParameters Validation() => new TokenValidationParameters
        {
            IssuerSigningKey = _key,
            ValidAlgorithms = new[] { SecurityAlgorithms.EcdsaSha256 },
        };

        public SslStream Connect(TcpClient client, string host)
        {
            var ssl = new SslStream(client.GetStream(), false);
            ssl.AuthenticateAsClient(host);
            return ssl;
        }

        public void Audit(Action<string> log, string subject) => log($"JWT issued for {subject} (RS256)");
    }
}
