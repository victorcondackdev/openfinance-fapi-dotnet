# openfinance-fapi-dotnet

[![CI](https://github.com/victorcondackdev/openfinance-fapi-dotnet/actions/workflows/ci.yml/badge.svg)](https://github.com/victorcondackdev/openfinance-fapi-dotnet/actions/workflows/ci.yml)

Cliente de **iniciação de pagamentos do Open Finance Brasil** para .NET 8, no perfil de segurança FAPI-BR. Port do pacote `fapi` de [openfinance-fapi-go](https://github.com/victorcondackdev/openfinance-fapi-go), e testado contra o sandbox de lá a cada push.

Sem dependências além do runtime: `System.Security.Cryptography` para PS256 e mTLS, `System.Text.Json.Nodes` para os payloads. Compatível com trimming.

## O fluxo

```
iniciadora (.NET)                                   detentora (sandbox Go)
  │ GET /.well-known/openid-configuration  ── mTLS ──▶ exige PAR, S256, tokens cert-bound
  │ POST /token  client_credentials + private_key_jwt (PS256)
  │ POST /open-banking/payments/v4/consents  corpo JWS assinado ─▶ AWAITING_AUTHORISATION
  │ POST /par  request object PS256 (PKCE S256, scope consent:<id>)
  │ GET /authorize?request_uri=…  ─────────────▶ 302 ?code&state&iss
  │ POST /token  authorization_code + code_verifier ─▶ access_token + id_token (validado)
  │ POST /pix/payments  x-idempotency-key, JWS ─▶ RCVD → ACCP → ACSC
  │ GET /consents/<id>  ───────────────────────▶ CONSUMED
```

O cliente valida o que um banco de verdade exige que a iniciadora valide: `issuer` da discovery, `state` e `iss` no callback (RFC 9207), assinatura/`aud`/`nonce`/`exp` do ID token, assinatura e `aud`/`iss` das respostas JWS e o eco do `x-fapi-interaction-id`. Só aceita `PS256` — `alg: none` e RS256 são recusados.

## Uso

```csharp
using FapiClient client = await FapiClient.CreateAsync(new FapiClientOptions
{
    Issuer = "https://127.0.0.1:8443",
    ClientId = "iniciadora-demo",
    OrgId = orgId,
    ServerOrgId = serverOrgId,
    RedirectUri = "https://iniciadora.example/callback",
    Kid = "iniciadora-sig-1",
    SigningKey = signingKey,            // RSA registrada no JWKS do cliente
    ClientCertificate = clientCert,     // certificado mTLS (BRCAC)
    TrustAnchors = caCerts,             // null = store do sistema
});

TokenResponse cc = await client.ClientCredentialsAsync("payments");
PaymentConsent consent = await client.CreatePaymentConsentAsync(cc.AccessToken, "12345678909",
    new Creditor("PESSOA_JURIDICA", "11222333000181", "Loja Exemplo"), "149.90");

AuthorizationRequest ar = await client.PushAuthorizationAsync(consent.ConsentId);
// redirecione o usuário para ar.Url; ao voltar no redirect_uri:
(TokenResponse token, IdTokenClaims id) = await client.ExchangeAsync(ar, callbackUrl);

PixPaymentResult p = await client.CreatePixPaymentAsync(token.AccessToken, Jose.NewUuid(), new PixPaymentRequest
{
    EndToEndId = FapiClient.EndToEndId("12345678", DateTimeOffset.UtcNow),
    LocalInstrument = "DICT",
    Proxy = "loja@exemplo.com.br",
    CnpjInitiator = "99888777000166",
    Amount = "149.90",
    CreditorAccount = new CreditorAccount("87654321", "123456", "CACC"),
});
```

## Rodando contra o sandbox

```bash
go run github.com/victorcondackdev/openfinance-fapi-go/cmd/ofb-sandbox@latest -addr 127.0.0.1:8443 -dir ./sandbox
dotnet run --project samples/OpenFinance.Fapi.Demo -- ./sandbox
```

```
1. discovery  https://127.0.0.1:8443 (PAR required: true)
2. token      client_credentials, scope "payments"
3. consent    urn:transmissora:… AWAITING_AUTHORISATION
4. PAR        request object pushed (PS256, PKCE S256)
5. exchange   id_token sub 12345678909, acr urn:brasil:openbanking:loa2
6. payment    E12345678202611271902ikTspo4BKO4 RCVD
              → ACSC
7. consent    CONSUMED
8. second payment refused: 422 CONSENTIMENTO_INVALIDO
```

O sandbox gera a CA, o certificado e a chave do cliente, a chave de assinatura e um `client.json`; o sample lê tudo de lá.

## Testes

- **Vetores publicados**: PKCE da RFC 7636 (apêndice B), thumbprint da RFC 7638 (seção 3.1).
- **Paridade com Go**: tokens PS256 assinados pelo `jose` em Go (chaves 2048 e 3072) verificados em .NET, thumbprints e desafios PKCE iguais. Como PS256 é aleatório, o job de CI gera um lote novo a cada execução em vez de comparar arquivos.
- **Interop**: o job `interop` sobe o `ofb-sandbox` em Go e roda o fluxo completo do sample, incluindo a recusa do segundo pagamento com consentimento consumido.

Regerar os vetores: `go -C tools/vecgen run . > tests/OpenFinance.Fapi.Tests/Parity/GoVectors.g.cs`, com o repositório Go clonado ao lado.

## Escopo

Isso é um cliente de estudo e um ponto de partida, não um produto certificado: não passa pela suíte de conformidade da OpenID Foundation, não fala com o Diretório de Participantes e cobre só consentimentos e pagamentos Pix imediatos da API de pagamentos v4.

## Licença

MIT
