# Supported Standards

The credential formats, protocols and trust frameworks VC-K implements, with what is supported of each.
[Limitations](limitations.md) lists what is missing.
{ .vck-lead }

## Credential Formats

SD-JWT VC
:   The privacy-preserving JSON format with selective disclosure:
    [SD-JWT-based Verifiable Credentials]({{ config.extra.links.sd_jwt_vc }}), including type
    metadata and JWT VC issuer metadata, built on
    [Selective Disclosure for JSON Web Tokens (RFC 9901)](https://datatracker.ietf.org/doc/html/rfc9901) with key
    binding JWTs and nested disclosures. Its claims are `SelectiveDisclosureItem`s in an `SdJwtSigned`.

ISO mdoc and mDL
:   The CBOR-based format of ISO/IEC 18013-5 (the mobile driving licence) and its generalization to any document type,
    presented remotely following ISO/IEC 18013-7. Its claims are `IssuerSignedItem`s in a `Document`, signed through a
    `MobileSecurityObject`.

W3C Verifiable Credentials
:   A rudimentary implementation of the [W3C VC Data Model]({{ config.extra.links.w3c_vc_data_model }}) as plain JWT, without
    anything around DIDs. The `credentialSubject` is a `JsonElement`.

The content of particular credentials, such as the EU PID or the mDL, is defined by credential schemes that register
with VC-K. See [Credential Schemes](../guides/credential-schemes.md).

## OpenID for Verifiable Credential Issuance

VC-K implements both sides of [OpenID4VCI 1.0]({{ config.extra.links.openid4vci }}): the wallet with `OpenId4VciClient`,
`OpenId4VciProtocolClient` and `OpenId4VciKtorClient`, and the issuer with `OpenId4VciServer`. Supported:

* Pre-authorized code grants and the authorization code flow.
* Credential selection with authorization details and scopes.
* Pushed authorization requests (PAR), DPoP, and attestation-based client authentication, for example with a wallet
  instance attestation.
* Proofs of possession with key attestations, and encrypted credential requests and responses.
* Signed credential issuer metadata, validated against the access and registration certificates of the provider.

The [wallet](../guides/wallet.md) and [issuer](../guides/issuer.md) guides show both sides.

## OpenID for Verifiable Presentations

VC-K implements holder and verifier of [OpenID4VP 1.0]({{ config.extra.links.openid4vp }}): `OpenId4VpHolder`,
`OpenId4VpProtocolClient` and `OpenId4VpKtorHolder` in the wallet, `OpenId4VpVerifier` in the relying party. Supported:

* Same-device and cross-device flows.
* The response modes `direct_post`, `direct_post.jwt`, `dc_api` and `dc_api.jwt`.
* Request objects by value or by reference, signed, encrypted or both.
* Verifier attestations, and `verifier_info` attestations with formats defined by a profile, such as
  `registration_cert`.
* Signed, encrypted, or signed and encrypted responses.
* The Digital Credentials Query Language (DCQL).
* ISO `DeviceRequest` presentation for direct ISO/IEC 18013-5 and Digital Credentials API transports.

The [wallet](../guides/wallet.md) and [verifier](../guides/verifier.md) guides show both sides.

## Digital Credentials API

The [W3C Digital Credentials API]({{ config.extra.links.dc_api }}) lets a website ask the browser for a credential, and
the browser hands the request to a wallet on the device. VC-K supports it in both roles: `DcApiHolder` in the wallet,
`DcApiVerifier` in the relying party. Both carry OpenID4VP and ISO/IEC 18013-7 Annex C over the API. Browser support
varies; [caniuse.com]({{ config.extra.links.dc_api_support }}) tracks it.

## Profiles

VC-K follows the [High Assurance Interoperability Profile (HAIP)]({{ config.extra.links.haip }}) of OpenID4VC and the
relevant profiles of the [EUDI Architecture and Reference Framework (ARF)]({{ config.extra.links.eudi_arf }}).
[EUDI Wallet Compatibility](eudi.md) goes into detail.

## Validation and Trust

Lists of Trusted Entities
:   ETSI TS 119 602 (LoTE), as the source of trust anchors for issuers, status list signers and relying parties.

Access and registration certificates
:   ETSI TS 119 475: WRPAC and WRPRC of relying parties and credential issuers, including whether a relying party is
    registered for the data it requests.

Token Status List
:   Status list tokens as JWT and CWT, for revocation and suspension.

[Credential Validation](../guides/validation.md) describes the checks and how to configure them.

## Remote Signing

VC-K carries the data model of the [Cloud Signature Consortium API]({{ config.extra.links.csc_api }})
in `csc-data-classes`, and the authorization of remote qualified signatures over OAuth 2.0 and OpenID4VP in
`vck-openid`. The signing scenarios of the [live playground](../playground.md) show wallet-centric and RP-centric
signing.

## Zero-Knowledge Proofs for ISO mdoc

VC-K carries zero-knowledge requests for ISO mdoc through DCQL and ISO device requests, and a wallet can generate proofs
with a registered backend such as `vck-longfellow`. Verifying these proofs is not implemented yet. See
[Zero-Knowledge Proofs](../guides/zkp.md).
