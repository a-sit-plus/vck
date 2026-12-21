# Glossary

Terms of the EUDI Wallet ecosystem, and where VC-K implements them.
{ .vck-lead }

ARF
:   The Architecture and Reference Framework of the EUDI Wallet: the European Commission's technical framework that
    profiles the formats and protocols wallets, issuers and relying parties use. See the
    [ARF]({{ config.extra.links.eudi_arf }}).

Cross-device flow
:   A presentation or issuance where the request starts on one device, typically a website on a computer, and the wallet
    runs on another, typically a phone. The devices connect through a QR code that the phone scans. The opposite of a
    same-device flow.

DC API (Digital Credentials API)
:   A W3C browser API with which a website asks for a credential, and the browser and operating system hand the request
    to a wallet on the device. It carries OpenID4VP or ISO/IEC 18013-7 Annex C requests. See the
    [specification]({{ config.extra.links.dc_api }}).

DCQL (Digital Credentials Query Language)
:   The JSON query language of OpenID4VP 1.0 with which a verifier says which credentials and claims it requests, and
    which alternatives it accepts.

EAA, QEAA
:   (Qualified) Electronic Attestation of Attributes: a credential issued by a trust service provider under eIDAS. A
    QEAA comes from a qualified trust service provider and has the strongest legal effect. A PuB-EAA is issued by or
    on behalf of a public body.

EUDI Wallet
:   The European Digital Identity Wallet that the eIDAS 2 regulation requires every Member State to offer its citizens.

HAIP
:   The OpenID4VC High Assurance Interoperability Profile: a profile of OpenID4VCI and OpenID4VP for high assurance use
    cases, which the EUDI Wallet follows. See the [specification]({{ config.extra.links.haip }}).

Holder
:   The party that receives credentials and presents them, in practice the wallet. In VC-K, `HolderAgent`.

IACA
:   Issuing Authority Certificate Authority: the root certificate of an ISO mdoc issuer, under which document signer
    certificates are issued.

Issuer
:   The party that issues credentials, also called credential issuer or attestation provider. In VC-K, `IssuerAgent`,
    with `OpenId4VciServer` for the protocol.

KB-JWT (Key Binding JWT)
:   The JWT that a holder appends to an SD-JWT when presenting it, signed with the key the credential is bound to. It
    proves that the presenter holds that key, and binds the presentation to the verifier's nonce and audience.

LoTE (List of Trusted Entities)
:   A signed list of trusted issuers, relying parties, wallet providers or other entities, following ETSI TS 119 602.
    VC-K filters such lists with `LoTEFilterService`.

mdoc
:   A credential in the CBOR-based format of ISO/IEC 18013-5, also called ISO mdoc. The mDL is one document type; the
    format works for any.

mDL (mobile driving licence)
:   The driving licence on a phone, as defined by ISO/IEC 18013-5, with the document type `org.iso.18013.5.1.mDL`.

OpenID4VCI
:   OpenID for Verifiable Credential Issuance: the protocol with which a wallet obtains credentials from an issuer, based
    on OAuth 2.0. See the [specification]({{ config.extra.links.openid4vci }}).

OpenID4VP
:   OpenID for Verifiable Presentations: the protocol with which a verifier requests credentials from a wallet, based on
    OAuth 2.0. See the [specification]({{ config.extra.links.openid4vp }}).

PID (Person Identification Data)
:   The credential that identifies a natural person in the EUDI Wallet, issued by or on behalf of a Member State. VC-K
    ships the EU PID as SD-JWT VC and as ISO mdoc.

QTSP
:   Qualified Trust Service Provider: a trust service provider with qualified status under eIDAS, such as a provider of
    qualified electronic signatures or of QEAAs.

Relying party
:   A party that relies on credentials presented to it, such as an online service that lets you log in with your PID. In
    the protocols it is the verifier. Relying parties of the EUDI Wallet register and authenticate with an access
    certificate (WRPAC) and may carry a registration certificate (WRPRC).

Same-device flow
:   A presentation or issuance where the website or app that starts the request and the wallet run on the same device.
    The request reaches the wallet through a link or the Digital Credentials API. The opposite of a cross-device flow.

SD-JWT VC
:   SD-JWT-based Verifiable Credentials: a credential format in JSON, in which the holder discloses claims selectively.
    Each claim is hidden behind a digest, and the holder reveals only the disclosures it chooses to present.

Status list
:   A compressed list, signed by the issuer, that holds the status of many credentials, such as whether they are
    revoked. A credential references its entry. VC-K implements Token Status Lists, as JWT and CWT.

Verifier
:   The party that requests and checks a presentation. In VC-K, `OpenId4VpVerifier` or `DcApiVerifier`. See also
    relying party.

WIA, WUA
:   Wallet Instance Attestation and Wallet Unit Attestation: statements by the wallet provider that a wallet instance
    is genuine and in good standing. The issuer checks the WIA when the wallet authenticates as an OAuth 2.0 client,
    and a key attestation when the wallet proves possession of the keys a credential is to be bound to.

Wallet provider
:   The organization that provides a wallet solution and vouches for its instances with wallet instance attestations
    and key attestations.

WRPAC, WRPRC
:   Wallet-relying party access certificate and wallet-relying party registration certificate, following ETSI TS 119
    475. The access certificate authenticates a relying party or issuer; the registration certificate says which data
    it is registered to request.
