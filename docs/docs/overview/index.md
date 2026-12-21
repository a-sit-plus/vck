# VC-K in a Nutshell

VC-K is a Kotlin Multiplatform library for issuing, holding, presenting and verifying digital credentials on the JVM,
Android and iOS. It covers the wallet, the verifier and the credential issuer of the EU Digital Identity Wallet
ecosystem.
{ .vck-lead }

We built VC-K at A-SIT Plus for our own wallet, issuer and relying party, which run on the
[live playground](../playground.md). It supports SD-JWT VC, ISO mdoc (including the mobile driving licence) and, in a
basic form, W3C Verifiable Credentials. Credentials are issued over OpenID for Verifiable Credential Issuance 1.0 and
presented over OpenID for Verifiable Presentations 1.0, the Digital Credentials API, or ISO/IEC 18013-5 proximity.

## Who It Is For

* **Wallet developers** who need to receive credentials over OpenID4VCI, store them, and present them remotely over
  OpenID4VP, through the Digital Credentials API, or in proximity following ISO/IEC 18013-5. See the
  [Wallet](../guides/wallet.md) guide.
* **Verifier and relying party developers** who request credentials with DCQL and need to validate what comes back,
  including trust, revocation status and registration. See the [Verifier](../guides/verifier.md) guide.
* **Issuer developers** who run an OpenID4VCI credential issuer with an OAuth 2.0 authorization server, proofs of
  possession, key attestations and status lists. See the [Issuer](../guides/issuer.md) guide.

## Which Artifact to Depend On

All artifacts are published to Maven Central under the group `at.asitplus.wallet`. Most projects depend on one of the
first three; each brings the ones above it in the table.

| Artifact | Use it for |
| --- | --- |
| `vck` | The core: creating, issuing, storing, presenting and verifying credentials, and the validation API for credentials, presentations, relying parties and credential issuers. |
| `vck-openid` | OAuth 2.0, OpenID4VCI and OpenID4VP for wallets, issuers and verifiers. Its protocol clients return `HttpExchange`s for any HTTP stack, its servers return `PreparedHttpResponse`s. |
| `vck-openid-ktor` | Ready-made Ktor clients for OAuth 2.0, OpenID4VCI and OpenID4VP holders, which send the requests of `vck-openid` for you. |
| `vck-longfellow` | A zero-knowledge proof backend for ISO mdoc, based on Longfellow ZK. See [Zero-Knowledge Proofs](../guides/zkp.md). |
| `vck-ios` | Not on Maven: the Swift package for iOS apps, with everything above. See [iOS and the Swift Package](../guides/ios.md). |

The data-class modules hold wire models and serializers only. They work without the rest of VC-K, for example in a
backend that only needs to parse OpenID metadata:

| Artifact | Holds | Depends on |
| --- | --- | --- |
| `openid-data-classes` | OpenID, OAuth 2.0, DCQL, DC API, token status list and ISO mdoc wire models | `csc-data-classes`, `etsi-data-classes`, `rfc3986-uri-syntax` |
| `csc-data-classes` | The [Cloud Signature Consortium API]({{ config.extra.links.csc_api }}) data model | nothing from VC-K |
| `etsi-data-classes` | ETSI TS 119 602 (Lists of Trusted Entities) and ETSI TS 119 475 (access and registration certificates) | `rfc3986-uri-syntax` |
| `rfc3986-uri-syntax` | [RFC 3986](https://datatracker.ietf.org/doc/html/rfc3986) URI parsing and value types | nothing from VC-K |
| `sd-jwt-type-metadata` | SD-JWT VC type metadata | `rfc3986-uri-syntax` |

Declare a dependency on `at.asitplus.wallet:vck`, `at.asitplus.wallet:vck-openid` or `at.asitplus.wallet:vck-openid-ktor`
in the version you need. VC-K brings everything else with it: serialization, and cryptography through
[_Signum_]({{ config.extra.links.signum_home }}).

!!! warning "Do not add serialization dependencies yourself"
    VC-K depends on specific versions of `kotlinx-serialization`. If your code base already depends on it, use the
    `vck-versionCatalog` artifact to keep the versions in sync instead of declaring them by hand.

    The deprecated Gradle plugin `io.spring.dependency-management` breaks dependency resolution
    ([#226](https://github.com/a-sit-plus/vck/issues/226)); do not use it in projects that depend on VC-K.

## Credential Types

VC-K implements credential formats. What a particular credential contains is described by a credential scheme, which
your application registers. `vck` ships the definitions of the EU PID and the mobile driving licence; further
credentials are in our [credentials collection]({{ config.extra.links.credentials_collection }}), and
[Credential Schemes](../guides/credential-schemes.md) shows how to register these and your own.

You can depend on a credential library and on VC-K at the same time, for example to use a newer VC-K than the one a
credential library was built against.

## Before You Start

Read the [limitations](limitations.md): W3C VC support is basic, and certificate path validation and revocation are
left to your application. [Supported Standards](standards.md) lists what is implemented of each specification, and the
[API docs](../dokka/index.html) cover every class.
