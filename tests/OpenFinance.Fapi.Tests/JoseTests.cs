using System.Security.Cryptography;
using System.Text.Json.Nodes;

namespace OpenFinance.Fapi.Tests;

public class JoseTests
{
    private static readonly RSA Key = RSA.Create(2048);

    [Fact]
    public void SignVerifyRoundTrip()
    {
        string tok = Jose.Sign(Key, "k1", "JWT", new JsonObject { ["iss"] = "a", ["n"] = 1 });
        JsonNode payload = Jose.Verify(tok, Key);
        Assert.Equal("a", (string?)payload["iss"]);
        (JsonNode header, _) = Jose.Parse(tok);
        Assert.Equal("PS256", (string?)header["alg"]);
        Assert.Equal("k1", (string?)header["kid"]);
    }

    [Fact]
    public void TamperedPayloadFails()
    {
        string tok = Jose.Sign(Key, "k1", "JWT", new JsonObject { ["iss"] = "a" });
        string[] parts = tok.Split('.');
        parts[1] = Jose.B64("{\"iss\":\"b\"}"u8);
        Assert.Throws<JoseException>(() => Jose.Verify(string.Join('.', parts), Key));
        using RSA other = RSA.Create(2048);
        Assert.Throws<JoseException>(() => Jose.Verify(tok, other));
    }

    [Fact]
    public void AlgNoneIsRejected()
    {
        string none = Jose.B64("{\"alg\":\"none\"}"u8) + "." + Jose.B64("{}"u8) + ".";
        Assert.Contains("only PS256", Assert.Throws<JoseException>(() => Jose.Verify(none, Key)).Message);
        Assert.Throws<JoseException>(() => Jose.Parse("a.b"));
    }

    [Fact]
    public void UnknownKidIsRejected()
    {
        string tok = Jose.Sign(Key, "k2", "JWT", new JsonObject());
        Assert.Contains("unknown key id", Assert.Throws<JoseException>(() => Jose.Verify(tok, new[] { Jwk.FromRsa(Key, "k1") })).Message);
    }

    [Fact]
    public void ThumbprintRfc7638()
    {
        var jwk = new Jwk("", "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw", "AQAB");
        Assert.Equal("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", jwk.Thumbprint());
    }

    [Fact]
    public void PkceRfc7636() => Assert.Equal("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", Jose.PkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));

    [Fact]
    public void RandomPkceShape()
    {
        (string v, string c) = Jose.Pkce();
        Assert.Equal(43, v.Length);
        Assert.Equal(c, Jose.PkceChallenge(v));
    }

    [Fact]
    public void Base64UrlRoundTrip()
    {
        byte[] data = [0xfb, 0xff, 0x00, 0x10];
        string s = Jose.B64(data);
        Assert.DoesNotContain("=", s);
        Assert.DoesNotContain("+", s);
        Assert.Equal(data, Jose.FromB64(s));
    }

    [Fact]
    public void EndToEndIdShape()
    {
        string id = FapiClient.EndToEndId("12345678", new DateTimeOffset(2026, 11, 27, 13, 5, 0, TimeSpan.Zero));
        Assert.Equal(32, id.Length);
        Assert.StartsWith("E12345678202611271305", id);
        Assert.Matches("^[a-zA-Z0-9]{11}$", id[21..]);
    }
}
