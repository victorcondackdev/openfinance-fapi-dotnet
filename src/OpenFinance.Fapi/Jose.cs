using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;

namespace OpenFinance.Fapi;

/// <summary>A JWS could not be parsed or verified.</summary>
public sealed class JoseException : Exception
{
    /// <summary>Creates the exception.</summary>
    public JoseException(string message)
        : base(message)
    {
    }

    /// <summary>Creates the exception.</summary>
    public JoseException()
        : this("jose: invalid JWS")
    {
    }

    /// <summary>Creates the exception.</summary>
    public JoseException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>An RSA public JSON Web Key.</summary>
/// <param name="Kid">Key id.</param>
/// <param name="N">Modulus, base64url.</param>
/// <param name="E">Exponent, base64url.</param>
public sealed record Jwk(string Kid, string N, string E)
{
    /// <summary>Describes an RSA public key as a PS256 signing JWK.</summary>
    public static Jwk FromRsa(RSA key, string kid)
    {
        ArgumentNullException.ThrowIfNull(key);
        RSAParameters p = key.ExportParameters(false);
        return new Jwk(kid, Jose.B64(TrimZeros(p.Modulus!)), Jose.B64(TrimZeros(p.Exponent!)));
    }

    private static byte[] TrimZeros(byte[] b)
    {
        int i = 0;
        while (i < b.Length - 1 && b[i] == 0)
        {
            i++;
        }

        return b[i..];
    }

    /// <summary>The public key.</summary>
    public RSA ToRsa()
    {
        var rsa = RSA.Create();
        rsa.ImportParameters(new RSAParameters { Modulus = Jose.FromB64(N), Exponent = Jose.FromB64(E) });
        return rsa;
    }

    /// <summary>RFC 7638 SHA-256 thumbprint, base64url.</summary>
    public string Thumbprint() => Jose.B64(SHA256.HashData(Encoding.UTF8.GetBytes("{\"e\":\"" + E + "\",\"kty\":\"RSA\",\"n\":\"" + N + "\"}")));

    /// <summary>Parses one key of a JWKS.</summary>
    public static Jwk FromJson(JsonNode node)
    {
        ArgumentNullException.ThrowIfNull(node);
        if ((string?)node["kty"] != "RSA")
        {
            throw new JoseException("jose: kty is not RSA");
        }

        return new Jwk((string?)node["kid"] ?? "", (string?)node["n"] ?? "", (string?)node["e"] ?? "");
    }

    /// <summary>The JSON form.</summary>
    public JsonObject ToJson() => new() { ["kty"] = "RSA", ["kid"] = Kid, ["use"] = "sig", ["alg"] = "PS256", ["n"] = N, ["e"] = E };
}

/// <summary>
/// The JOSE subset Open Finance Brasil needs: compact JWS with PS256 (RSASSA-PSS, SHA-256,
/// salt length equal to the hash), JWK sets, RFC 7638 thumbprints and x5t#S256.
/// </summary>
public static class Jose
{
    /// <summary>base64url without padding.</summary>
    public static string B64(ReadOnlySpan<byte> data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>Decodes base64url.</summary>
    public static byte[] FromB64(string s)
    {
        ArgumentNullException.ThrowIfNull(s);
        string t = s.Replace('-', '+').Replace('_', '/');
        t += (t.Length % 4) switch { 2 => "==", 3 => "=", 0 => "", _ => throw new JoseException("jose: invalid base64url") };
        try
        {
            return Convert.FromBase64String(t);
        }
        catch (FormatException e)
        {
            throw new JoseException("jose: invalid base64url", e);
        }
    }

    /// <summary>Signs the JSON payload with PS256.</summary>
    public static string Sign(RSA key, string kid, string typ, JsonNode payload)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(payload);
        var header = new JsonObject { ["alg"] = "PS256", ["kid"] = kid, ["typ"] = typ };
        string input = B64(Encoding.UTF8.GetBytes(header.ToJsonString())) + "." + B64(Encoding.UTF8.GetBytes(payload.ToJsonString()));
        byte[] sig = key.SignData(Encoding.ASCII.GetBytes(input), HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        return input + "." + B64(sig);
    }

    /// <summary>Splits a JWS without verifying it.</summary>
    public static (JsonNode Header, JsonNode Payload) Parse(string token)
    {
        ArgumentNullException.ThrowIfNull(token);
        string[] parts = token.Split('.');
        if (parts.Length != 3)
        {
            throw new JoseException("jose: malformed JWS");
        }

        try
        {
            JsonNode header = JsonNode.Parse(FromB64(parts[0])) ?? throw new JoseException("jose: malformed JWS");
            JsonNode payload = JsonNode.Parse(FromB64(parts[1])) ?? throw new JoseException("jose: malformed JWS");
            return (header, payload);
        }
        catch (System.Text.Json.JsonException e)
        {
            throw new JoseException("jose: malformed JWS", e);
        }
    }

    /// <summary>Verifies a PS256 JWS; any other algorithm, including none, is refused.</summary>
    public static JsonNode Verify(string token, RSA key)
    {
        ArgumentNullException.ThrowIfNull(key);
        (JsonNode header, JsonNode payload) = Parse(token);
        if ((string?)header["alg"] != "PS256")
        {
            throw new JoseException("jose: algorithm not allowed (only PS256)");
        }

        int dot = token.LastIndexOf('.');
        bool ok = key.VerifyData(Encoding.ASCII.GetBytes(token[..dot]), FromB64(token[(dot + 1)..]), HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        return ok ? payload : throw new JoseException("jose: signature verification failed");
    }

    /// <summary>Verifies with the key named by the JWS kid.</summary>
    public static JsonNode Verify(string token, IReadOnlyList<Jwk> keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        (JsonNode header, _) = Parse(token);
        string kid = (string?)header["kid"] ?? "";
        Jwk jwk = keys.FirstOrDefault(k => k.Kid == kid) ?? throw new JoseException("jose: unknown key id \"" + kid + "\"");
        using RSA rsa = jwk.ToRsa();
        return Verify(token, rsa);
    }

    /// <summary>x5t#S256: base64url SHA-256 of the certificate DER.</summary>
    public static string CertThumbprint(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return B64(SHA256.HashData(certificate.RawData));
    }

    /// <summary>RFC 7636 S256 challenge.</summary>
    public static string PkceChallenge(string verifier) => B64(SHA256.HashData(Encoding.ASCII.GetBytes(verifier ?? "")));

    /// <summary>A random 43-character verifier and its challenge.</summary>
    public static (string Verifier, string Challenge) Pkce()
    {
        string v = B64(RandomNumberGenerator.GetBytes(32));
        return (v, PkceChallenge(v));
    }

    /// <summary>An RFC 4122 v4 UUID.</summary>
    public static string NewUuid() => Guid.NewGuid().ToString("D");
}
