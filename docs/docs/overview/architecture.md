# Architecture

VC-K has four layers, each in modules of its own: wire models, credentials, protocols, and HTTP transport. A layer
depends only on the ones below it.
{ .vck-lead }

If you want to change VC-K itself, the contributor guide [ARCHITECTURE.md]({{ config.extra.links.vck_architecture }})
goes into module boundaries and refactoring rules.

## The Modules

| Module | Builds on |
| --- | --- |
| `vck-ios` | `vck-openid-ktor`, and through it everything below |
| `vck-openid-ktor` | `vck-openid` |
| `vck-openid` | `vck` |
| `vck-longfellow` | `vck` |
| `vck` | `openid-data-classes`, `etsi-data-classes`, `sd-jwt-type-metadata` |
| `openid-data-classes` | `csc-data-classes`, `rfc3986-uri-syntax` |
| `etsi-data-classes`, `sd-jwt-type-metadata` | `rfc3986-uri-syntax` |

_vck_
:   The core. It creates, issues, stores, presents and verifies credentials in every supported format. `HolderAgent`
    and `IssuerAgent` are the main entry points, named after the roles of the W3C VC Data Model; verifiers validate
    with `CredentialValidator`. It also holds DCQL matching, trust-list filtering and the built-in EU PID and mDL
    credential definitions. It knows nothing about HTTP.

_vck-openid_
:   The protocols: OAuth 2.0, OpenID4VCI, OpenID4VP, the Digital Credentials API, and the CSC API for remote signing.
    `OpenId4VpHolder` and `OpenId4VpVerifier` present and verify, `OpenId4VciClient` and `OpenId4VciServer` issue.

_vck-openid-ktor_
:   Transport only. Its Ktor clients (`OAuth2KtorClient`, `OpenId4VciKtorClient`, `OpenId4VpKtorHolder`) send the
    requests that `vck-openid` prepares, in the right order. They contain no protocol logic of their own.

_vck-longfellow_
:   An optional zero-knowledge proof backend for ISO mdoc presentations.

_vck-ios_
:   The Swift package. It bundles everything above, plus adapters for Apple types such as `SecKey` and
    `SecCertificate`, into one XCFramework.

The remaining modules hold wire models and serializers only; [Which Artifact to Depend On](index.md#which-artifact-to-depend-on)
lists them.

## Bring Your Own HTTP Stack

The protocol clients in `vck-openid` never send a request. Each call returns an `HttpExchange`: you send the requests
it hands you with the HTTP client of your choice, and pass the responses back until the exchange is done. Everything
that ends up in a header, such as DPoP proofs and nonces, client attestations and retries, is handled by the exchange.

On the server side, authorization server, credential issuer and verifier return protocol results, and
`toHttpResponse()` turns each into a `PreparedHttpResponse` with status, headers and body. You write it out unchanged
from your Spring controller, Ktor route or anything else.

If you use Ktor on the client side, `vck-openid-ktor` runs the exchanges for you. See [HTTP Stacks](../guides/ktor.md).

## Presentation Flow

A presentation request goes through the same steps, whether it arrives over OpenID4VP, the Digital Credentials API or
ISO/IEC 18013-5 proximity:

1. The holder matches the request against its credential store, which yields every credential that fits.
2. The user chooses what to share.
3. The holder creates the presentation.
4. The protocol wraps it: as an OpenID4VP `vp_token`, or as an ISO `DeviceResponse`.

Matching and presentation live in `vck`; only the last step differs by protocol.

## Validation

Every artifact a party receives is validated into a `ValidationReport`: credentials, presentations, status lists,
relying parties, key attestations and issuer metadata. A report lists every check with its outcome, and its decision
follows from the `ValidationPolicy` you choose. A value is handed out as validated only if the report accepts it.

A policy can relax trust, status and timeliness checks, so that a wallet can show the report and ask the user.
Signatures, holder binding, nonces and audiences are never relaxed. See
[Credential Validation](../guides/validation.md).

## Dependencies and Conventions

VC-K runs on the JVM, Android and iOS from common Kotlin code. It uses kotlinx-serialization for JSON and CBOR,
kotlinx-datetime for time, and Napier for logging. Cryptography, ASN.1, JOSE and COSE come from
[_Signum_]({{ config.extra.links.signum_home }}), our multiplatform crypto library, which uses the platform's key stores
on Android and iOS.

Public APIs return [KmmResult]({{ config.extra.links.kmmresult }}) instead of Kotlin's `Result`, so they stay
usable from Swift. Most classes take their collaborators as constructor parameters with defaults: you replace what
you need, such as a credential store or a key, and keep the rest.
