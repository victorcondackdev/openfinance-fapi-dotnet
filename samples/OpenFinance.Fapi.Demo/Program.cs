// A .NET payment initiator against the openfinance-fapi-go sandbox:
//
//   go run github.com/victorcondackdev/openfinance-fapi-go/cmd/ofb-sandbox@latest -addr 127.0.0.1:8443 -dir ./sandbox
//   dotnet run --project samples/OpenFinance.Fapi.Demo -- ./sandbox
//
// The sandbox writes its CA, the client certificate and key, the signing key and client.json.
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using OpenFinance.Fapi;

string dir = args.Length > 0 ? args[0] : "sandbox";
JsonNode cfg = JsonNode.Parse(File.ReadAllText(Path.Combine(dir, "client.json")))!;
using var pem = X509Certificate2.CreateFromPemFile(Path.Combine(dir, "client.pem"), Path.Combine(dir, "client-key.pem"));
using var clientCert = new X509Certificate2(pem.Export(X509ContentType.Pkcs12));
using RSA signingKey = RSA.Create();
signingKey.ImportFromPem(File.ReadAllText(Path.Combine(dir, "signing-key.pem")));
var anchors = new X509Certificate2Collection();
anchors.ImportFromPemFile(Path.Combine(dir, "ca.pem"));

using FapiClient client = await FapiClient.CreateAsync(new FapiClientOptions
{
    Issuer = (string)cfg["issuer"]!,
    ClientId = (string)cfg["clientId"]!,
    OrgId = (string)cfg["orgId"]!,
    ServerOrgId = (string)cfg["serverOrgId"]!,
    RedirectUri = (string)cfg["redirectUri"]!,
    Kid = (string)cfg["kid"]!,
    SigningKey = signingKey,
    ClientCertificate = clientCert,
    TrustAnchors = anchors,
});
Console.WriteLine($"1. discovery  {client.Discovery["issuer"]} (PAR required: {client.Discovery["require_pushed_authorization_requests"]})");

TokenResponse cc = await client.ClientCredentialsAsync("payments");
Console.WriteLine($"2. token      client_credentials, scope \"{cc.Scope}\"");

PaymentConsent consent = await client.CreatePaymentConsentAsync(cc.AccessToken, "12345678909", new Creditor("PESSOA_JURIDICA", "11222333000181", "Loja Exemplo"), "149.90");
Console.WriteLine($"3. consent    {consent.ConsentId} {consent.Status}");

AuthorizationRequest ar = await client.PushAuthorizationAsync(consent.ConsentId);
Console.WriteLine("4. PAR        request object pushed (PS256, PKCE S256)");

string callback = await client.FollowAuthorizationAsync(ar.Url);
(TokenResponse token, IdTokenClaims id) = await client.ExchangeAsync(ar, callback);
Console.WriteLine($"5. exchange   id_token sub {id.Subject}, acr {id.Acr}");

PixPaymentResult p = await client.CreatePixPaymentAsync(token.AccessToken, Jose.NewUuid(), new PixPaymentRequest
{
    EndToEndId = FapiClient.EndToEndId("12345678", DateTimeOffset.UtcNow),
    LocalInstrument = "DICT",
    Proxy = "loja@exemplo.com.br",
    CnpjInitiator = "99888777000166",
    Amount = "149.90",
    CreditorAccount = new CreditorAccount("87654321", "123456", "CACC"),
});
Console.WriteLine($"6. payment    {p.EndToEndId} {p.Status}");
for (int i = 0; i < 20 && p.Status is "RCVD" or "ACCP"; i++)
{
    await Task.Delay(500);
    p = await client.GetPaymentAsync(token.AccessToken, p.PaymentId);
}

Console.WriteLine($"              → {p.Status}");
consent = await client.GetConsentAsync(cc.AccessToken, consent.ConsentId);
Console.WriteLine($"7. consent    {consent.Status}");

try
{
    await client.CreatePixPaymentAsync(token.AccessToken, Jose.NewUuid(), new PixPaymentRequest
    {
        EndToEndId = FapiClient.EndToEndId("12345678", DateTimeOffset.UtcNow),
        LocalInstrument = "MANU",
        CnpjInitiator = "99888777000166",
        Amount = "149.90",
        CreditorAccount = new CreditorAccount("87654321", "123456", "CACC"),
    });
    Console.WriteLine("ERROR: a consumed consent paid twice");
    return 1;
}
catch (FapiException e)
{
    Console.WriteLine($"8. second payment refused: {e.Status} {e.Code}");
}

return p.Status == "ACSC" && consent.Status == "CONSUMED" ? 0 : 1;
