# Issuer

An issuer service hands out credentials with OpenID4VCI. `OpenId4VciServer` from `vck-openid` implements the protocol;
your HTTP framework only exposes the metadata, nonce and credential endpoints, forwards the request data, and writes out
the `PreparedHttpResponse` it gets back unchanged. Status codes and headers, e.g. `Cache-Control: no-store`,
`DPoP-Nonce` and `WWW-Authenticate`, are set by VC-K.
{ .vck-lead }

## The Credential Issuer

{% from 'annotations.jinja' import annotated %}

{% call annotated() %}
```kotlin
--8<-- "docs/HttpExchangeExamples.kt:oid4vci-issuer-server"
```

1. The authorization server, e.g. a `SimpleAuthorizationService`; see below.
2. `GET /.well-known/openid-credential-issuer`. Returns signed metadata if the `Accept` header asks for
   `application/jwt`.
3. `POST /nonce`.
4. `POST /credential`. Your `credentialDataProvider` supplies the claims of the credential for the authenticated user.
5. `401` with `WWW-Authenticate` for token and DPoP errors, `400` for credential errors; any other error is yours to
   handle.
{% endcall %}

### Expose the Endpoints

Map the three functions to your framework's routes, and write out each response with the converter from
[HTTP Stacks](ktor.md#server-side). The examples reach the functions above through `issuer`.

=== "Spring"

    ```kotlin
    --8<-- "docs/SpringExamples.kt:spring-issuer-controller"
    ```

    1. The public URL of the endpoint, as the wallet called it, not the one behind your reverse proxy: DPoP proofs
       are bound to it.

=== "http4k"

    ```kotlin
    --8<-- "docs/Http4kExamples.kt:http4k-issuer-routes"
    ```

    1. http4k handlers do not suspend.
    2. The public URL of the endpoint, as the wallet called it, not the one behind your reverse proxy: DPoP proofs
       are bound to it.

=== "Ktor"

    ```kotlin
    --8<-- "docs/KtorServerExamples.kt:ktor-issuer-routes"
    ```

    1. The public URL of the endpoint, as the wallet called it, not the one behind your reverse proxy: DPoP proofs
       are bound to it.

## The Authorization Server

The authorization server works the same way: convert the results of `SimpleAuthorizationService`, e.g. of
`parWithDpopNonce` and `tokenWithDpopNonce`, with `toHttpResponse()`, and its errors with
`OAuth2Exception.toHttpResponse()`.

It supports pre-authorized code grants and the authorization code flow, pushed authorization requests, DPoP, and
attestation-based client authentication, e.g. with a Wallet Instance Attestation.

## Proofs and Key Attestations

Wallets prove possession of the key a credential is bound to, optionally with a key attestation from their wallet
provider. Attestations are accepted but not required by default. Set `requireKeyAttestation = true` on
`OpenId4VciServer` to reject proofs without one, or pass your own `ProofValidator` to control how attestations are
checked. A key attestation has to attest exactly the key of the proof. Pass a `statusListTokenResolver` so that the
status of an attestation can be checked.

## Encryption

Encrypted credential requests and responses are handled by the `IssuerEncryptionService` you pass as
`encryptionService`. By default the issuer accepts both plain and encrypted messages; `requireRequestEncryption` and
`requireResponseEncryption` make encryption mandatory. Pass `decryptionKeyMaterial`, because the default key is
ephemeral and changes with every restart.

## Signed Metadata

Signed metadata are created with `signMetadata`. Its default signs with an ephemeral key without a certificate, which
no wallet can trust: pass a `SignJwt` with the key and chain of your access certificate (WRPAC). Wallets validate the
signature against the access and registration certificates of the provider.

## Status Lists

`IssuerAgent` gives every credential a reference into a Token Status List through its `StatusListAgent`. Set the
agent's `statusListBaseUrl` to where you serve the list, and answer requests there with `provideStatusListToken`.
Revoke a credential with `revokeCredentialByIndex` or `revokeCredentialByIdentifier`. The default agent keeps its state
in memory, so pass an `IssuerCredentialStore` that persists it.

Verifiers and wallets resolve the entries with a `StatusValidator`; see [Credential Validation](validation.md).
