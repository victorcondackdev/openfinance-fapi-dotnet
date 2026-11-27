using System.Security.Cryptography;
using System.Text.Json.Nodes;

namespace OpenFinance.Fapi.Tests.Parity;

public class ParityTests
{
    [Fact]
    public void GoSignedTokensVerifyInDotNet()
    {
        foreach (var v in GoVectors.Signed)
        {
            var jwk = new Jwk(v.Kid, v.N, v.E);
            Assert.Equal(v.Thumbprint, jwk.Thumbprint());
            JsonNode payload = Jose.Verify(v.Token, new[] { jwk });
            Assert.Equal(JsonNode.Parse(v.Payload)!.ToJsonString(), payload.ToJsonString());

            // Re-exporting the key gives the same JWK members.
            using RSA rsa = jwk.ToRsa();
            Jwk back = Jwk.FromRsa(rsa, v.Kid);
            Assert.Equal(v.N, back.N);
            Assert.Equal(v.E, back.E);
        }
    }

    [Fact]
    public void PkceChallenges()
    {
        foreach (var v in GoVectors.Pkce)
        {
            Assert.Equal(v.Challenge, Jose.PkceChallenge(v.Verifier));
        }
    }
}
