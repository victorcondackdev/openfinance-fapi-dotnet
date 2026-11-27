using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;

namespace OpenFinance.Fapi;

/// <summary>Configuration of a <see cref="FapiClient"/>.</summary>
public sealed record FapiClientOptions
{
    /// <summary>The institution's issuer URL.</summary>
    public required string Issuer { get; init; }

    /// <summary>OAuth client_id.</summary>
    public required string ClientId { get; init; }

    /// <summary>The initiator's organisation id (iss of signed bodies).</summary>
    public required string OrgId { get; init; }

    /// <summary>The institution's organisation id (aud of signed bodies).</summary>
    public required string ServerOrgId { get; init; }

    /// <summary>Registered redirect URI.</summary>
    public required string RedirectUri { get; init; }

    /// <summary>Signing key registered in the client's JWKS.</summary>
    public required RSA SigningKey { get; init; }

    /// <summary>Key id of the signing key.</summary>
    public required string Kid { get; init; }

    /// <summary>mTLS client certificate with private key.</summary>
    public required X509Certificate2 ClientCertificate { get; init; }

    /// <summary>Trust anchors for the institution's TLS certificate; null means the system store.</summary>
    public X509Certificate2Collection? TrustAnchors { get; init; }

    /// <summary>Clock.</summary>
    public TimeProvider Time { get; init; } = TimeProvider.System;
}

/// <summary>An error response from the institution.</summary>
public sealed class FapiException : Exception
{
    /// <summary>Creates the exception.</summary>
    public FapiException(int status, string code, string detail)
        : base(string.Create(CultureInfo.InvariantCulture, $"fapi: {status} {code}: {detail}"))
    {
        Status = status;
        Code = code;
        Detail = detail;
    }

    /// <summary>Creates the exception.</summary>
    public FapiException()
        : this(0, "", "")
    {
    }

    /// <summary>Creates the exception.</summary>
    public FapiException(string message)
        : this(0, "", message)
    {
    }

    /// <summary>Creates the exception.</summary>
    public FapiException(string message, Exception innerException)
        : base(message, innerException)
    {
        Code = "";
        Detail = message;
    }

    /// <summary>HTTP status (302 for authorization errors in the redirect).</summary>
    public int Status { get; }

    /// <summary>OAuth error or Open Finance error code.</summary>
    public string Code { get; } = "";

    /// <summary>Description.</summary>
    public string Detail { get; } = "";
}

/// <summary>An access token response.</summary>
/// <param name="AccessToken">Access token.</param>
/// <param name="Scope">Granted scope.</param>
/// <param name="ExpiresIn">Lifetime in seconds.</param>
/// <param name="IdToken">ID token, for authorization_code.</param>
public sealed record TokenResponse(string AccessToken, string Scope, int ExpiresIn, string? IdToken);

/// <summary>A pushed authorization request in progress.</summary>
/// <param name="Url">Where to send the user.</param>
/// <param name="State">state.</param>
/// <param name="Nonce">nonce.</param>
/// <param name="Verifier">PKCE verifier.</param>
/// <param name="ConsentId">Consent being authorised.</param>
public sealed record AuthorizationRequest(string Url, string State, string Nonce, string Verifier, string ConsentId);

/// <summary>Validated ID token claims.</summary>
/// <param name="Subject">sub.</param>
/// <param name="Acr">acr.</param>
/// <param name="Expires">exp.</param>
public sealed record IdTokenClaims(string Subject, string Acr, DateTimeOffset Expires);

/// <summary>A payment consent.</summary>
/// <param name="ConsentId">consentId.</param>
/// <param name="Status">AWAITING_AUTHORISATION, AUTHORISED, REJECTED or CONSUMED.</param>
/// <param name="Amount">payment.amount.</param>
/// <param name="Created">creationDateTime.</param>
/// <param name="Expires">expirationDateTime.</param>
/// <param name="RejectionCode">rejectionReason.code, if rejected.</param>
public sealed record PaymentConsent(string ConsentId, string Status, string Amount, DateTimeOffset Created, DateTimeOffset Expires, string? RejectionCode);

/// <summary>A Pix payment.</summary>
/// <param name="PaymentId">paymentId.</param>
/// <param name="EndToEndId">endToEndId.</param>
/// <param name="Status">RCVD, ACCP, ACSC or RJCT.</param>
/// <param name="RejectionCode">rejectionReason.code, if rejected.</param>
public sealed record PixPaymentResult(string PaymentId, string EndToEndId, string Status, string? RejectionCode);

/// <summary>Creditor of a payment consent.</summary>
/// <param name="PersonType">PESSOA_NATURAL or PESSOA_JURIDICA.</param>
/// <param name="CpfCnpj">CPF or CNPJ.</param>
/// <param name="Name">Name.</param>
public sealed record Creditor(string PersonType, string CpfCnpj, string Name);

/// <summary>Destination account of a Pix.</summary>
/// <param name="Ispb">ISPB.</param>
/// <param name="Number">Account number.</param>
/// <param name="AccountType">CACC, SVGS, TRAN, SLRY.</param>
/// <param name="Issuer">Branch, if any.</param>
public sealed record CreditorAccount(string Ispb, string Number, string AccountType, string? Issuer = null);

/// <summary>A Pix payment initiation.</summary>
public sealed record PixPaymentRequest
{
    /// <summary>endToEndId (see <see cref="FapiClient.EndToEndId"/>).</summary>
    public required string EndToEndId { get; init; }

    /// <summary>MANU, DICT, QRDN, QRES or INIC.</summary>
    public required string LocalInstrument { get; init; }

    /// <summary>Pix key, required except for MANU.</summary>
    public string? Proxy { get; init; }

    /// <summary>The initiator's CNPJ.</summary>
    public required string CnpjInitiator { get; init; }

    /// <summary>Amount, "0.00".</summary>
    public required string Amount { get; init; }

    /// <summary>Destination account.</summary>
    public required CreditorAccount CreditorAccount { get; init; }

    /// <summary>Free text for the payee.</summary>
    public string? RemittanceInformation { get; init; }
}

/// <summary>
/// Open Finance Brasil payment initiator client (FAPI-BR): discovery, private_key_jwt,
/// PKCE S256, PS256 request objects pushed with PAR, code exchange with ID token validation,
/// mTLS on every call, and the payments v4 API with signed JWT bodies.
/// </summary>
public sealed class FapiClient : IDisposable
{
    private readonly FapiClientOptions _o;
    private readonly HttpClient _http;
    private JsonNode _discovery = new JsonObject();
    private List<Jwk> _keys = [];

    private FapiClient(FapiClientOptions o)
    {
        _o = o;
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            SslOptions = new SslClientAuthenticationOptions
            {
                ClientCertificates = [o.ClientCertificate],
                RemoteCertificateValidationCallback = Validate,
            },
        };
        _http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
    }

    private bool Validate(object sender, X509Certificate? cert, X509Chain? chain, SslPolicyErrors errors)
    {
        if (_o.TrustAnchors is null)
        {
            return errors == SslPolicyErrors.None;
        }

        if (cert is null || (errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0)
        {
            return false;
        }

        using var custom = new X509Chain();
        custom.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        custom.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        custom.ChainPolicy.CustomTrustStore.AddRange(_o.TrustAnchors);
        using var leaf = new X509Certificate2(cert);
        return custom.Build(leaf);
    }

    /// <summary>The mTLS HTTP client (redirects are not followed).</summary>
    public HttpClient Http => _http;

    /// <summary>The server's OpenID configuration.</summary>
    public JsonNode Discovery => _discovery;

    /// <summary>Fetches discovery and keys and checks the server supports the profile.</summary>
    public static async Task<FapiClient> CreateAsync(FapiClientOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        var c = new FapiClient(options);
        try
        {
            c._discovery = await c.GetJsonAsync(options.Issuer.TrimEnd('/') + "/.well-known/openid-configuration", cancellationToken).ConfigureAwait(false);
            if ((string?)c._discovery["issuer"] != options.Issuer)
            {
                throw new FapiException(0, "discovery", "issuer differs from the configured one");
            }

            if (string.IsNullOrEmpty((string?)c._discovery["pushed_authorization_request_endpoint"]))
            {
                throw new FapiException(0, "discovery", "server does not offer PAR");
            }

            if (!(c._discovery["code_challenge_methods_supported"]?.AsArray().Any(x => (string?)x == "S256") ?? false))
            {
                throw new FapiException(0, "discovery", "server does not support PKCE S256");
            }

            if ((bool?)c._discovery["tls_client_certificate_bound_access_tokens"] != true)
            {
                throw new FapiException(0, "discovery", "server does not issue certificate-bound tokens");
            }

            JsonNode jwks = await c.GetJsonAsync((string)c._discovery["jwks_uri"]!, cancellationToken).ConfigureAwait(false);
            c._keys = jwks["keys"]!.AsArray().Select(k => Jwk.FromJson(k!)).ToList();
            return c;
        }
        catch
        {
            c.Dispose();
            throw;
        }
    }

    private string Endpoint(string name) => (string?)_discovery[name] ?? throw new FapiException(0, "discovery", name + " missing");

    private async Task<JsonNode> GetJsonAsync(string url, CancellationToken ct)
    {
        using HttpResponseMessage resp = await _http.GetAsync(new Uri(url), ct).ConfigureAwait(false);
        string body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            throw new FapiException((int)resp.StatusCode, "http", url);
        }

        return JsonNode.Parse(body)!;
    }

    private long Now => _o.Time.GetUtcNow().ToUnixTimeSeconds();

    private string ClientAssertion() => Jose.Sign(_o.SigningKey, _o.Kid, "JWT", new JsonObject
    {
        ["iss"] = _o.ClientId,
        ["sub"] = _o.ClientId,
        ["aud"] = (string?)_discovery["issuer"],
        ["jti"] = Jose.NewUuid(),
        ["iat"] = Now,
        ["exp"] = Now + 60,
    });

    private async Task<JsonNode> PostFormAsync(string endpoint, Dictionary<string, string> form, CancellationToken ct)
    {
        form["client_id"] = _o.ClientId;
        form["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
        form["client_assertion"] = ClientAssertion();
        using var content = new FormUrlEncodedContent(form);
        using HttpResponseMessage resp = await _http.PostAsync(new Uri(endpoint), content, ct).ConfigureAwait(false);
        string body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        JsonNode? json = body.Length > 0 ? JsonNode.Parse(body) : null;
        if (!resp.IsSuccessStatusCode)
        {
            throw new FapiException((int)resp.StatusCode, (string?)json?["error"] ?? "http", (string?)json?["error_description"] ?? body);
        }

        return json!;
    }

    private static TokenResponse ToToken(JsonNode j) => new((string)j["access_token"]!, (string?)j["scope"] ?? "", (int?)j["expires_in"] ?? 0, (string?)j["id_token"]);

    /// <summary>A client_credentials token (e.g. scope "payments" to create consents).</summary>
    public async Task<TokenResponse> ClientCredentialsAsync(string scope, CancellationToken cancellationToken = default)
        => ToToken(await PostFormAsync(Endpoint("token_endpoint"), new() { ["grant_type"] = "client_credentials", ["scope"] = scope }, cancellationToken).ConfigureAwait(false));

    /// <summary>Signs a request object for the consent and pushes it with PAR.</summary>
    public async Task<AuthorizationRequest> PushAuthorizationAsync(string consentId, CancellationToken cancellationToken = default)
    {
        (string verifier, string challenge) = Jose.Pkce();
        string state = Jose.B64(RandomNumberGenerator.GetBytes(16));
        string nonce = Jose.B64(RandomNumberGenerator.GetBytes(16));
        string ro = Jose.Sign(_o.SigningKey, _o.Kid, "oauth-authz-req+jwt", new JsonObject
        {
            ["iss"] = _o.ClientId,
            ["aud"] = (string?)_discovery["issuer"],
            ["client_id"] = _o.ClientId,
            ["response_type"] = "code",
            ["redirect_uri"] = _o.RedirectUri,
            ["scope"] = "openid payments consent:" + consentId,
            ["state"] = state,
            ["nonce"] = nonce,
            ["code_challenge"] = challenge,
            ["code_challenge_method"] = "S256",
            ["nbf"] = Now,
            ["exp"] = Now + 300,
            ["jti"] = Jose.NewUuid(),
        });
        JsonNode resp = await PostFormAsync(Endpoint("pushed_authorization_request_endpoint"), new() { ["request"] = ro }, cancellationToken).ConfigureAwait(false);
        string url = Endpoint("authorization_endpoint") + "?client_id=" + Uri.EscapeDataString(_o.ClientId) + "&request_uri=" + Uri.EscapeDataString((string)resp["request_uri"]!);
        return new AuthorizationRequest(url, state, nonce, verifier, consentId);
    }

    /// <summary>
    /// Follows the authorization URL as the user's browser would and returns the redirect back to
    /// the initiator (sandbox use; real users authorise in their bank's app).
    /// </summary>
    public async Task<string> FollowAuthorizationAsync(string url, CancellationToken cancellationToken = default)
    {
        using HttpResponseMessage resp = await _http.GetAsync(new Uri(url), cancellationToken).ConfigureAwait(false);
        if (resp.StatusCode != HttpStatusCode.Found || resp.Headers.Location is null)
        {
            throw new FapiException((int)resp.StatusCode, "authorize", await resp.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false));
        }

        return resp.Headers.Location.ToString();
    }

    /// <summary>
    /// Finishes the flow from the callback URL: checks state and iss (RFC 9207), exchanges the
    /// code with the PKCE verifier and validates the ID token.
    /// </summary>
    public async Task<(TokenResponse Token, IdTokenClaims IdToken)> ExchangeAsync(AuthorizationRequest request, string callbackUrl, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var q = System.Web.HttpUtility.ParseQueryString(new Uri(callbackUrl).Query);
        if (q["state"] != request.State)
        {
            throw new FapiException(0, "state", "state mismatch");
        }

        if (q["iss"] != (string?)_discovery["issuer"])
        {
            throw new FapiException(0, "iss", "iss parameter missing or from another issuer");
        }

        if (q["error"] is { } error)
        {
            throw new FapiException(302, error, q["error_description"] ?? "");
        }

        TokenResponse t = ToToken(await PostFormAsync(Endpoint("token_endpoint"), new()
        {
            ["grant_type"] = "authorization_code",
            ["code"] = q["code"] ?? "",
            ["redirect_uri"] = _o.RedirectUri,
            ["code_verifier"] = request.Verifier,
        }, cancellationToken).ConfigureAwait(false));
        JsonNode id = Jose.Verify(t.IdToken ?? throw new FapiException(0, "id_token", "missing"), _keys);
        if ((string?)id["iss"] != (string?)_discovery["issuer"] || (string?)id["aud"] != _o.ClientId || (string?)id["nonce"] != request.Nonce)
        {
            throw new FapiException(0, "id_token", "issuer, audience or nonce mismatch");
        }

        long exp = (long?)id["exp"] ?? 0;
        if (exp <= Now)
        {
            throw new FapiException(0, "id_token", "expired");
        }

        return (t, new IdTokenClaims((string?)id["sub"] ?? "", (string?)id["acr"] ?? "", DateTimeOffset.FromUnixTimeSeconds(exp)));
    }

    private async Task<JsonNode> CallAsync(HttpMethod method, string path, string token, string? idempotencyKey, JsonNode? data, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(method, new Uri(_o.Issuer.TrimEnd('/') + path));
        string fid = Jose.NewUuid();
        req.Headers.Add("Authorization", "Bearer " + token);
        req.Headers.Add("x-fapi-interaction-id", fid);
        req.Headers.Add("Accept", "application/jwt");
        if (idempotencyKey is not null)
        {
            req.Headers.Add("x-idempotency-key", idempotencyKey);
        }

        if (data is not null)
        {
            string jws = Jose.Sign(_o.SigningKey, _o.Kid, "JWT", new JsonObject
            {
                ["aud"] = _o.ServerOrgId,
                ["iss"] = _o.OrgId,
                ["jti"] = Jose.NewUuid(),
                ["iat"] = Now,
                ["data"] = data,
            });
            req.Content = new StringContent(jws, Encoding.ASCII, "application/jwt");
        }

        using HttpResponseMessage resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
        string body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!resp.Headers.TryGetValues("x-fapi-interaction-id", out IEnumerable<string>? echoed) || echoed.FirstOrDefault() != fid)
        {
            throw new FapiException((int)resp.StatusCode, "x-fapi-interaction-id", "not echoed by the server");
        }

        if (!resp.IsSuccessStatusCode)
        {
            JsonNode? err = null;
            try
            {
                err = JsonNode.Parse(body)?["errors"]?[0];
            }
            catch (System.Text.Json.JsonException)
            {
            }

            throw new FapiException((int)resp.StatusCode, (string?)err?["code"] ?? "http", (string?)err?["detail"] ?? body);
        }

        JsonNode envelope = Jose.Verify(body.Trim(), _keys);
        if ((string?)envelope["aud"] != _o.OrgId || (string?)envelope["iss"] != _o.ServerOrgId)
        {
            throw new FapiException((int)resp.StatusCode, "signature", "signed response aud/iss mismatch");
        }

        return envelope["data"]!;
    }

    private static PaymentConsent ToConsent(JsonNode d) => new(
        (string)d["consentId"]!,
        (string)d["status"]!,
        (string?)d["payment"]?["amount"] ?? "",
        DateTimeOffset.Parse((string)d["creationDateTime"]!, CultureInfo.InvariantCulture),
        DateTimeOffset.Parse((string)d["expirationDateTime"]!, CultureInfo.InvariantCulture),
        (string?)d["rejectionReason"]?["code"]);

    private static PixPaymentResult ToPayment(JsonNode d) => new((string)d["paymentId"]!, (string)d["endToEndId"]!, (string)d["status"]!, (string?)d["rejectionReason"]?["code"]);

    /// <summary>Creates a payment consent (client_credentials token).</summary>
    public async Task<PaymentConsent> CreatePaymentConsentAsync(string token, string loggedUserCpf, Creditor creditor, string amount, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(creditor);
        var data = new JsonObject
        {
            ["loggedUser"] = new JsonObject { ["document"] = new JsonObject { ["identification"] = loggedUserCpf, ["rel"] = "CPF" } },
            ["creditor"] = new JsonObject { ["personType"] = creditor.PersonType, ["cpfCnpj"] = creditor.CpfCnpj, ["name"] = creditor.Name },
            ["payment"] = new JsonObject { ["type"] = "PIX", ["currency"] = "BRL", ["amount"] = amount },
        };
        return ToConsent(await CallAsync(HttpMethod.Post, "/open-banking/payments/v4/consents", token, Jose.NewUuid(), data, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>Reads a consent.</summary>
    public async Task<PaymentConsent> GetConsentAsync(string token, string consentId, CancellationToken cancellationToken = default)
        => ToConsent(await CallAsync(HttpMethod.Get, "/open-banking/payments/v4/consents/" + consentId, token, null, null, cancellationToken).ConfigureAwait(false));

    /// <summary>Initiates the consented Pix; the idempotency key makes retries safe.</summary>
    public async Task<PixPaymentResult> CreatePixPaymentAsync(string token, string idempotencyKey, PixPaymentRequest payment, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(payment);
        var account = new JsonObject { ["ispb"] = payment.CreditorAccount.Ispb, ["number"] = payment.CreditorAccount.Number, ["accountType"] = payment.CreditorAccount.AccountType };
        if (payment.CreditorAccount.Issuer is not null)
        {
            account["issuer"] = payment.CreditorAccount.Issuer;
        }

        var data = new JsonObject
        {
            ["endToEndId"] = payment.EndToEndId,
            ["localInstrument"] = payment.LocalInstrument,
            ["cnpjInitiator"] = payment.CnpjInitiator,
            ["payment"] = new JsonObject { ["amount"] = payment.Amount, ["currency"] = "BRL" },
            ["creditorAccount"] = account,
        };
        if (payment.Proxy is not null)
        {
            data["proxy"] = payment.Proxy;
        }

        if (payment.RemittanceInformation is not null)
        {
            data["remittanceInformation"] = payment.RemittanceInformation;
        }

        JsonNode result = await CallAsync(HttpMethod.Post, "/open-banking/payments/v4/pix/payments", token, idempotencyKey, data, cancellationToken).ConfigureAwait(false);
        JsonArray list = result.AsArray();
        return list.Count == 1 ? ToPayment(list[0]!) : throw new FapiException(0, "payments", "expected one payment");
    }

    /// <summary>Reads a payment.</summary>
    public async Task<PixPaymentResult> GetPaymentAsync(string token, string paymentId, CancellationToken cancellationToken = default)
        => ToPayment(await CallAsync(HttpMethod.Get, "/open-banking/payments/v4/pix/payments/" + paymentId, token, null, null, cancellationToken).ConfigureAwait(false));

    /// <summary>A Pix end-to-end id: "E", ISPB, UTC AAAAMMDDHHMM, 11 random alphanumerics.</summary>
    public static string EndToEndId(string ispb, DateTimeOffset at)
    {
        const string Alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        Span<char> tail = stackalloc char[11];
        for (int i = 0; i < 11; i++)
        {
            tail[i] = Alnum[RandomNumberGenerator.GetInt32(Alnum.Length)];
        }

        return "E" + ispb + at.UtcDateTime.ToString("yyyyMMddHHmm", CultureInfo.InvariantCulture) + new string(tail);
    }

    /// <inheritdoc />
    public void Dispose() => _http.Dispose();
}
