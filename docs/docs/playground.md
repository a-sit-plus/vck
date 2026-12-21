# Live Playground

A wallet app, an issuing service and a relying party, all built with VC-K, run at
[wallet.a-sit.plus]({{ config.extra.links.playground }}). Install the wallet, load a credential, and present it,
remotely or in person.
{ .vck-lead }

!!! warning "Technology demonstrators"
    The playground's services and apps demonstrate technology. They come without guarantees of correctness or
    availability, and they change with every release. Use them to try things out and to test your own implementation,
    not as production services.

## What You Can Try

The playground's guides take you through each scenario step by step, on one device or with a second one.

Issue credentials
:   Load a credential such as the EU PID or the mobile driving licence into the wallet: scan a QR code shown on another
    device, or start from the wallet and log in through the phone's browser. You log in with a basic test account, with
    an [ID Austria test identity]({{ config.extra.links.id_austria_test_identities }}), or with a national eID through
    eIDAS. See the [issuing guide]({{ config.extra.links.playground_guide_issue }}).

Present credentials remotely
:   Log in to the relying party over OpenID4VP, cross-device with a QR code or same-device with a link, or to the
    [ID Austria demo service provider]({{ config.extra.links.id_austria_demo_sp }}) through an eIDAS2 adapter. Browsers
    that support the [Digital Credentials API]({{ config.extra.links.dc_api_support }}) can request the credential
    through the API instead. See the [presentation guide]({{ config.extra.links.playground_guide_present }}).

Present credentials in person
:   Two phones exchange a credential following ISO/IEC 18013-5, over Bluetooth Low Energy, with device engagement by QR
    code or NFC. Both phones run the wallet app: one presents, the other verifies. The
    [presentation guide]({{ config.extra.links.playground_guide_present }}) covers this too.

Sign documents
:   Sign a PDF with a qualified signature authorized by your PID, through the [EGIZ driving app]({{ config.extra.links.egiz_driving_app }})
    and its QTSP: wallet-centric, with an ad-hoc certificate or one loaded in advance, or RP-centric, where the relying
    party obtains the certificate. See the [signing guide]({{ config.extra.links.playground_guide_sign }}).

The scenarios map onto the [guides](guides/wallet.md) of this manual: issuance is OpenID4VCI, remote presentation
OpenID4VP and the Digital Credentials API, and signing the CSC API.

## Demonstrators

All four are open source.

### Valera

Valera is the wallet: one Kotlin Compose Multiplatform code base for Android and iOS. It receives credentials over
OpenID4VCI and the Digital Credentials API, presents them over OpenID4VP, the Digital Credentials API and ISO/IEC
18013-5 proximity (BLE with QR or NFC engagement), generates zero-knowledge proofs for ISO mdoc requests, and validates
issuers, relying parties and credentials against trust lists.

It uses VC-K for all of its credential and protocol logic, including `CredentialValidator` for trust, Longfellow ZK
for zero-knowledge proofs (the backend that `vck-longfellow` integrates), and
[_Signum_]({{ config.extra.links.signum_home }}) for keys protected by the platform's biometrics or passcode.

| | |
| --- | --- |
| Source | [a-sit-plus/valera]({{ config.extra.links.valera_repo }}) |
| Android (12 or later) | [Google Play]({{ config.extra.links.valera_play }}), [open testing]({{ config.extra.links.valera_play_testing }}) |
| iOS (26 or later) | [TestFlight]({{ config.extra.links.valera_testflight }}) |

### Issuing Service

The issuing service is an OpenID4VCI 1.0 credential issuer with its own OAuth 2.0 authorization server, written with
Spring Boot. It issues SD-JWT VC and ISO mdoc credentials, such as the EU PID, the mDL and the tax ID, from the
attributes of the Austrian eID (ID Austria) or of a test login. It supports the authorization code and pre-authorized
code flows, PAR, issuance over the Digital Credentials API, signed metadata, wallet instance attestations, and token
status lists for revocation.

It is built on `IssuerAgent`, `OpenId4VciServer` and `SimpleAuthorizationService`, with `StatusListAgent` for status
lists and `OpenId4VpVerifier` with `CredentialValidator` for logging in with an EU PID.

| | |
| --- | --- |
| Source | [a-sit-plus/wallet-issuing-backend]({{ config.extra.links.issuer_repo }}) |
| Live service | [wallet-issuer.a-sit.plus]({{ config.extra.links.issuer_live }}) |

### Relying Party

The relying party is an OpenID4VP 1.0 verifier written with Spring Boot. It shows QR codes for cross-device flows,
links for same-device flows, and requests through the Digital Credentials API in browsers that support it. It requests
SD-JWT VC and ISO mdoc credentials with DCQL, and implements the test cases of the
[EUDI Wallets Launchpad 2026]({{ config.extra.links.eudi_launchpad_2026 }}).

It is built on `OpenId4VpVerifier`, `DcApiVerifier` and `CredentialPresentationRequestBuilder` from `vck-openid`,
`CredentialValidator` with `LoTEFilterService` for trust, and the `RemoteCredentialMetadataRegistry` of
`vck-openid-ktor` to fetch SD-JWT VC type metadata.

| | |
| --- | --- |
| Source | [a-sit-plus/wallet-relying-party]({{ config.extra.links.rp_repo }}) |
| Live service | [wallet-rp.a-sit.plus]({{ config.extra.links.rp_live }}) |

### Wallet Provider

The wallet provider vouches for wallet instances and their keys. It issues wallet instance attestations, which the
wallet uses for attestation-based client authentication at the issuer, and key attestations, which accompany the
proofs of possession in a credential request. Both carry a status list reference, so the provider can revoke them.
It checks the device's key and app attestation with
[_Warden Supreme_]({{ config.extra.links.warden_supreme_home }}).

On the receiving side, VC-K validates both attestations: see the [issuer guide](guides/issuer.md).

| | |
| --- | --- |
| Source | [a-sit-plus/wallet-provider]({{ config.extra.links.wallet_provider_repo }}) |

## Credentials

The playground issues credentials defined by the EU and credentials proposed by the POTENTIAL large-scale pilot. Each
is a small library that registers a credential scheme with VC-K, as [Credential Schemes](guides/credential-schemes.md)
describes.

| Credential | Library |
| --- | --- |
| All of them | [Credentials collection]({{ config.extra.links.credentials_collection }}) |
| EU Person Identification Data (PID) | [a-sit-plus/eu-pid-credential]({{ config.extra.links.credential_eu_pid }}) |
| Mobile driving licence (mDL) | [a-sit-plus/mobile-driving-licence-credential]({{ config.extra.links.credential_mdl }}) |
| Tax ID | [a-sit-plus/tax-id-credential]({{ config.extra.links.credential_tax_id }}) |

## Certificates

The issuer and the relying party sign with certificates under the playground's own root, an IACA certificate valid
from April 2026. Download it from [wallet.a-sit.plus]({{ config.extra.links.playground }}) when you configure trust in
your own wallet or verifier; it rotates. The certificates are also listed on the
[eIDAS dashboard]({{ config.extra.links.eidas_dashboard }}) of the European Commission (development environment).

## Building Your Own

The playground's components are applications, not libraries: they show one way to put VC-K together, with Spring Boot
on the server and Compose Multiplatform in the app. To build your own, start with the [guides](guides/wallet.md). If
you want a minimal iOS app, the [VC-K iOS demo app]({{ config.extra.links.vck_ios_demo }}) shows issuance and
presentation with the Swift package.
