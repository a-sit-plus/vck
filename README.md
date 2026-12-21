<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="vck-light.png">
  <source media="(prefers-color-scheme: light)" srcset="vck-dark.png">
  <img alt="VC-K – Verifiable Credentials Library for Kotlin Multiplatform" src="vck-dark.png">
</picture>


# VC-K – Verifiable Credentials Library for Kotlin Multiplatform

[![A-SIT Plus Official](https://raw.githubusercontent.com/a-sit-plus/a-sit-plus.github.io/709e802b3e00cb57916cbb254ca5e1a5756ad2a8/A-SIT%20Plus_%20official_opt.svg)](https://plus.a-sit.at/open-source.html)
[![GitHub license](https://img.shields.io/badge/license-Apache%20License%202.0-brightgreen.svg?style=flat)](http://www.apache.org/licenses/LICENSE-2.0)
[![Kotlin](https://img.shields.io/badge/kotlin-multiplatform--mobile-orange.svg?logo=kotlin)](http://kotlinlang.org)
[![Kotlin](https://img.shields.io/badge/kotlin-2.4.10-blue.svg?logo=kotlin)](http://kotlinlang.org)
[![Java](https://img.shields.io/badge/java-21-blue.svg?logo=OPENJDK)](https://www.oracle.com/java/technologies/downloads/#java21)
[![Android](https://img.shields.io/badge/Android-SDK--30-37AA55?logo=android)](https://developer.android.com/tools/releases/platforms#11)
[![Maven Central](https://img.shields.io/maven-central/v/at.asitplus.wallet/vck)](https://mvnrepository.com/artifact/at.asitplus.wallet/vck)

</div>

VC-K is a comprehensive **Kotlin Multiplatform** library for implementing digital identity solutions, with full support for modern credential standards and protocols. It enables developers to build wallet applications, verifier systems, and issuer services using a single, consistent API across multiple platforms.

Designed with developers in mind, VC-K provides a flexible, modular architecture that simplifies the implementation of complex identity workflows while maintaining compatibility with the broader digital identity ecosystem, including the EU Digital Identity Wallet (EUDI Wallet).

## Architecture

VC-K is split into published Kotlin Multiplatform modules that separate wire models, credential behavior, OpenID
protocol behavior, and Ktor transport integration.

The [manual](https://a-sit-plus.github.io/vck/latest/) describes each module. For a contributor-oriented guide to module boundaries, implementation entry points, and refactoring strategy, see
[ARCHITECTURE.md](ARCHITECTURE.md). For setup, building, testing, and publishing, see
[DEVELOPMENT.md](DEVELOPMENT.md).

## Features

VC-K implements multiple credential formats to ensure maximum interoperability:

- **W3C Verifiable Credentials Data Model**: Rudimentary implementation of the  [W3C VC Data Model](https://w3c.github.io/vc-data-model/) (skipping everything around DIDs)
- **SD-JWT VC**: Privacy-preserving credential format with selective disclosure capabilities, see [SD-JWT-based Verifiable Credentials](https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/) (including type metadata and JWT VC issuer metadata), built on [Selective Disclosure for JSON Web Tokens (RFC 9901)](https://datatracker.ietf.org/doc/html/rfc9901) with key binding JWTs and nested disclosures.
- **ISO 18013-5 and 18013-7**: ISO standard defining Mobile Driving Licence and its generalization mDoc credentials as a CBOR-based credential format

When using the plain JWT representation, the W3C VC `credentialSubject` is handled as `JsonElement`. For ISO mDoc claims see `IssuerSignedItems` and related classes like `Document` and `MobileSecurityObject`. For SD-JWT claims see `SelectiveDisclosureItem` and `SdJwtSigned`.

Other libraries implementing credential schemes may call `LibraryInitializer.registerExtensionLibrary()` to register with this library. See our implementation of the [EU PID credential](https://github.com/a-sit-plus/eu-pid-credential) and our implementation of the [Mobile Driving Licence](https://github.com/a-sit-plus/mobile-driving-licence-credential/) for examples. We also maintain a comprehensive list of [all credentials powered by this library](https://github.com/a-sit-plus/credentials-collection).

## OpenID Protocol Implementations

VC-K provides full implementations of the OpenID protocol family for credential issuance and presentation:

- **OpenID4VCI (OpenID for Verifiable Credential Issuance)**: Standards-compliant credential issuance flows ([OpenID for VCI](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html)), including:
    - Pre-authorized code grants
    - Authorization code flow
    - Credential selection with authorization details and scopes
    - Pushed authorization requests, DPoP, and attestation-based client authentication, e.g. with a Wallet Instance
      Attestation
    - Proofs of possession with key attestations, and encrypted credential requests and responses
    - Signed credential issuer metadata, validated against the access and registration certificates of the provider
    - See classes `OpenId4VciClient`, `OpenId4VciProtocolClient`, `OpenId4VciKtorClient` and `OpenId4VciServer`

- **OpenID4VP (OpenID for Verifiable Presentations)**: Complete holder and verifier implementation ([OpenID for VP](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html)), supporting:
    - Same device and cross-device flows
    - Response modes: `direct_post`, `direct_post.jwt`, `dc_api` and `dc_api.jwt`
    - Request objects by value or reference, signed and/or encrypted
    - Verifier attestations
    - `verifier_info` attestations with profile-defined formats (for example `registration_cert`)
    - Signed and/or encrypted responses
    - Digital Credential Query Language (DCQL)
    - ISO DeviceRequest presentation for direct ISO 18013-5 and DC API transports
    - See classes `OpenId4VpVerifier`, `OpenId4VpHolder`, `OpenId4VpProtocolClient` and `OpenId4VpKtorHolder`

The protocol clients in `vck-openid` (`OAuth2ProtocolClient`, `OpenId4VciProtocolClient`, `OpenId4VpProtocolClient`)
never send requests themselves: each call returns an `HttpExchange` to send with any HTTP stack, while the clients in
`vck-openid-ktor` send them with Ktor. Server-side, results convert to a `PreparedHttpResponse` to write out unchanged.

## Validation and Trust

Credentials, presentations, relying parties, and credential issuers are validated by one API in the package
`at.asitplus.wallet.lib.validation`: `CredentialValidator`, `RelyingPartyValidator`, and `IssuerMetadataValidator`
return a `ValidationReport` with every check (passed, failed with its cause, blocked, or not applicable), whose
`decision` follows from the `ValidationPolicy` you choose:

- **Trust**: issuers, status list signers, and relying parties are trusted through anchors configured per credential
  type, e.g. filtered from the EU Lists of Trusted Entities (LoTE, ETSI TS 119 602) with `LoTEFilterService`
- **Status**: Token Status List entries are resolved with a `StatusValidator` and your `StatusListTokenResolver`
- **Timeliness, holder binding, and required claims**, e.g. the claims the type metadata of a credential mark as
  mandatory
- **Registration**: access certificates (WRPAC) and registration certificates (WRPRC, ETSI TS 119 475) of relying
  parties and credential issuers, including whether a relying party is registered for the data it requests

A relaxed policy lets a wallet show a report instead of rejecting, e.g. to warn about an untrusted relying party, or to
store a credential of an untrusted issuer after the user accepts it.

## EUDI Wallet Compatibility

VC-K is built for the **EU Digital Identity Wallet (EUDI Wallet)** ecosystem:

- Implements the credential formats (SD-JWT VC, ISO mDoc) and protocols (OpenID4VCI, OpenID4VP, ISO/IEC 18013-5 and
  18013-7, Digital Credentials API) of the ARF (Architecture and Reference Framework)
- Validates trust and registration as the EUDI Wallet ecosystem defines it: Lists of Trusted Entities (ETSI TS 119 602),
  access and registration certificates of relying parties and credential issuers (ETSI TS 119 475), and Token Status
  Lists
- Compatible with the EUDI Wallet Reference Implementation

### Interoperability

VC-K has been tested against many wallet, issuer, and verifier implementations across the digital identity ecosystem:

- **[EUDI Wallets Launchpad 2026](https://ec.europa.eu/digital-building-blocks/sites/spaces/EUDIGITALIDENTITYWALLET/pages/973932074/Launchpad+about+2026)**
  (October 2026, Brussels): With VC-K as their base, A-SIT Plus' wallet, issuer, and relying party passed a large
  number of test cases.
- **[EUDI Wallets Launchpad 2025](https://ec.europa.eu/digital-building-blocks/sites/spaces/EUDIGITALIDENTITYWALLET/pages/924975727/EUDI+Wallets+Launchpad)**
  (December 2025, Brussels): With VC-K as their base, A-SIT Plus' wallet, issuer, and relying party passed a large
  number of test cases at the European Commission's first interoperability testing event for Member State wallets.
- **Interop Events of [POTENTIAL](https://www.digital-identity-wallet.eu/)**: VC-K has been successfully tested with
  multiple wallet implementations, issuer systems, and verifier platforms in cross-vendor credential exchange
  scenarios.


## Usage

VC-K uses a modular structure to separate concerns. Depending on the use cases you want to cover, you need different
artifacts, usually one of `at.asitplus.wallet:vck`, `vck-openid` or `vck-openid-ktor`:

|        Artefact        | Info                                                                                                                                                                                                                    |
|:----------------------:|:------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
|         `vck`          | VC-K base functionality. Contains business logic for creating, issuing, presenting, and verifying credentials, and the validation API for credentials, presentations, relying parties, and credential issuers.           |
|      `vck-openid`      | OAuth 2.0, OpenID4VCI, and OpenID4VP for wallets, issuers, and verifiers, with protocol clients returning `HttpExchange`s for any HTTP stack, and servers returning `PreparedHttpResponse`s.                             |
|   `vck-openid-ktor`    | Contains ktor-based OAuth 2.0 and OpenID4VCI client and OpenID4VP holder implementations.                                                                                                                               |
|    `vck-longfellow`    | Implementation of a registerable backend for ISO mDoc zero-knowledge proofs using [LongfellowZk](https://github.com/longfellow-zk/longfellow-zk)                                                                        |
|       `vck-ios`        | Swift package for iOS apps with all of the above, plus adapters for `SecKey` and `SecCertificate`. Not published to Maven, see [iOS and the Swift Package](https://a-sit-plus.github.io/vck/latest/guides/ios/).                                                         |
| `openid-data-classes`  | OpenID data classes. **Only depends on `csc-data-classes`, `etsi-data-classes` and `rfc3986-uri-syntax`** and can hence be used independently of VC-K!                                                                  |
|   `csc-data-classes`   | [CSC](https://cloudsignatureconsortium.org/wp-content/uploads/2025/01/csc-api-2.1.0.1.pdf) API and data model data classes. **Does not depend on any other vck artefact** and can hence be used independently of VC-K!  |
|  `etsi-data-classes`   | [ETSI TS 119 602](https://www.etsi.org/deliver/etsi_ts/119600_119699/119602/01.01.01_60/ts_119602v010101p.pdf) (LoTE) and ETSI TS 119 475 (WRPAC, WRPRC) data classes. **Depends on no vck artefact besides `rfc3986-uri-syntax`** and can hence be used independently of VC-K! |
|  `rfc3986-uri-syntax`  | [RFC 3986 URI Syntax](https://datatracker.ietf.org/doc/html/rfc3986) data classes. **Does not depend on any other vck artefact** and can hence be used independently of VC-K!                                           |
| `sd-jwt-type-metadata` | [SD-JWT VC](https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/) type metadata data classes. **Depends on no vck artefact besides `rfc3986-uri-syntax`** and can hence be used independently of VC-K!                             |

Everything else (serialization, crypto through Signum, …) is taken care of, so **do not** add serialization
dependencies manually. If your codebase depends on `kotlinx-serialization`, use the `vck-versionCatalog` artifact to
keep versions in sync. As discovered in [#226](https://github.com/a-sit-plus/vck/issues/226), the deprecated
`io.spring.dependency-management` causes issues.

The credentials themselves are separate artifacts, maintained in the
[credentials collection](https://github.com/a-sit-plus/credentials-collection). You may depend on credentials **and**
on VC-K, e.g. to use a more recent VC-K than a credential depends on.

## Documentation

**The [VC-K manual](https://a-sit-plus.github.io/vck/latest/) has all guides and examples:**

- [Wallet](https://a-sit-plus.github.io/vck/latest/guides/wallet/): receive credentials with OpenID4VCI, present them with OpenID4VP and the Digital
  Credentials API
- [Verifier](https://a-sit-plus.github.io/vck/latest/guides/verifier/): request and validate presentations with OpenID4VP and the Digital Credentials API
- [Issuer](https://a-sit-plus.github.io/vck/latest/guides/issuer/): issue credentials with OpenID4VCI
- [Credential validation](https://a-sit-plus.github.io/vck/latest/guides/validation/), [credential schemes](https://a-sit-plus.github.io/vck/latest/guides/credential-schemes/),
  [zero-knowledge proofs](https://a-sit-plus.github.io/vck/latest/guides/zkp/), [Ktor integration](https://a-sit-plus.github.io/vck/latest/guides/ktor/), and
  [iOS and the Swift package](https://a-sit-plus.github.io/vck/latest/guides/ios/)
- [Migrating from VC-K 9.0](https://a-sit-plus.github.io/vck/latest/migration/), and the [API docs](https://a-sit-plus.github.io/vck/latest/dokka/)

Try everything built with VC-K live in the [A-SIT Plus Wallet playground](https://wallet.a-sit.plus/).

## Limitations

 - Several parts of the W3C VC Data Model have not been fully implemented, i.e. everything around resolving cryptographic key material.
 - Anything related to ledgers (e.g. resolving DID documents) is out of scope.
 - JSON-LD is not supported for W3C credentials.
 - Trust in certificates is evaluated by walking the transported chain, without RFC 5280 path building,
   `pathLenConstraint` or `keyUsage`, and without certificate revocation (CRL, OCSP).
 - ISO mDoc zero-knowledge proof verification is not yet implemented: ZK mdoc presentations are validated like plain
   mdocs, their proofs are not verified.

## Contributing
External contributions are greatly appreciated! Be sure to observe the contribution guidelines (see [CONTRIBUTING.md](CONTRIBUTING.md)).
In particular, external contributions to this project are subject to the A-SIT Plus Contributor License Agreement (see also [CONTRIBUTING.md](CONTRIBUTING.md)).


<br>

---

| ![eu.svg](eu.svg)<br>&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | This project has received funding from the European Union’s Horizon 2020 research and innovation programme under grant agreement No 959072. |
|:---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------:|:--------------------------------------------------------------------------------------------------------------------------------------------|

---

| ![eu.svg](eu.svg) <br> Co&#8209;Funded&nbsp;by&nbsp;the<br>European&nbsp;Union |   This project has received funding from the European Union’s <a href="https://digital-strategy.ec.europa.eu/en/activities/digital-programme">Digital Europe Programme (DIGITAL)</a>, Project 101102655 — POTENTIAL.   |
|:------------------------------------------------------------------------------:|:-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|

---

<p align="center">
The Apache License does not apply to the logos, (including the A-SIT logo) and the project/module name(s), as these are the sole property of
A-SIT/A-SIT Plus GmbH and may not be used in derivative works without explicit permission!
</p>
