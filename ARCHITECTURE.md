# VC-K Architecture

This document is for contributors who need to implement features, change protocol behavior, or refactor code in this
repository. It focuses on where responsibilities live and how to change them without accidentally widening the public
API or mixing model, protocol, and transport concerns.

## Repository Shape

VC-K is a Kotlin Multiplatform library split into small published modules. The direct project dependencies are:

```text
vck-ios (iOS only, not published to Maven)
    -> vck-openid-ktor
    -> vck-openid
    -> vck
    -> openid-data-classes
    -> csc-data-classes

vck-openid-ktor
    -> vck-openid
    -> vck
    -> openid-data-classes

vck-openid
    -> vck
    -> openid-data-classes

vck-longfellow
    -> vck

vck
    -> openid-data-classes
    -> etsi-data-classes
    -> sd-jwt-type-metadata

openid-data-classes
    -> csc-data-classes
    -> rfc3986-uri-syntax (implementation dependency)

etsi-data-classes     -> rfc3986-uri-syntax
sd-jwt-type-metadata  -> rfc3986-uri-syntax
```

The standalone `*-data-classes` modules are intended to be usable without the higher-level VC-K behavior modules.
Keep them limited to data models, serializers, parsing helpers, and small value-level validation. Network calls,
persistence, credential issuance, credential presentation, and protocol state machines belong in `vck` or
`vck-openid`; transport integration belongs in `vck-openid-ktor`.

The root build contains the ten modules listed in `settings.gradle.kts`. EU PID, EU PID SD-JWT, and mDL credential
definitions that used to live in separate credential repositories are now source packages inside `vck`; they are not
additional Gradle modules or Git submodules.

## Module Responsibilities

### `vck`

`vck` is the core credential module. It owns the business logic for creating, issuing, storing, presenting, and
verifying credentials across supported formats.

Important areas:

- `vck/src/commonMain/kotlin/at/asitplus/wallet/lib/agent`
  Core application-facing abstractions and implementations: `Holder`, `HolderAgent`, `Issuer`, `IssuerAgent`,
  `KeyMaterial`, credential stores, nonce/status helpers, and credential issuance inputs/results.
- `vck/src/commonMain/kotlin/at/asitplus/wallet/lib/validation`
  Validation of credentials, presentations, and the other artifacts with reports, see *Validation*.
- `vck/src/commonMain/kotlin/at/asitplus/wallet/lib/agent/validation`
  The format-specific timeliness validators and VC-JWS content semantics that `CredentialValidator` uses.
- `vck/src/commonMain/kotlin/at/asitplus/wallet/lib/procedures/dcql`
  DCQL matching and submission logic over stored credentials.
- `vck/src/commonMain/kotlin/at/asitplus/wallet/lib/procedures/iso`
  `DeviceRequestAdapter`, which adapts stored credentials, submissions, and response documents to the ISO Device
  Retrieval rules in `openid-data-classes`.
- `vck/src/commonMain/kotlin/at/asitplus/wallet/lib/data`
  Core data structures used by the agents, including credential metadata registries and the protocol-neutral
  presentation request/selection model.
- `vck/src/commonMain/kotlin/at/asitplus/wallet/lib/etsi`
  Trust-list filtering and X.509 trust validation over models from `etsi-data-classes`.
- `vck/src/commonMain/kotlin/at/asitplus/wallet/lib/{cbor,jws}`
  COSE and JWS signing/verification service abstractions. The ISO mDoc CBOR wire model itself lives in
  `openid-data-classes` (`at.asitplus.iso`), not in `vck`.
- `vck/src/commonMain/kotlin/at/asitplus/wallet/{eupid,eupidsdjwt,mdl}`
  Built-in credential data elements, metadata documents, and ISO serializers for EU PID and mDL.

Refactor here when changing credential semantics, disclosure selection, verification rules, credential stores, or
format-specific behavior. Avoid adding OpenID transport or HTTP concerns to this module.

### `vck-openid`

`vck-openid` owns protocol behavior for OpenID4VCI, OpenID4VP, OAuth2, OIDC, and RQES/CSC flows. It depends on `vck`
for credential operations and on `openid-data-classes` for protocol wire models.

Important areas:

- `vck-openid/src/commonMain/kotlin/at/asitplus/wallet/lib/openid`
  OpenID4VP and Digital Credentials API behavior: `OpenId4VpHolder`, `OpenId4VpVerifier`, `DcApiHolder`,
  `DcApiVerifier`, request parsing/factories, response creation/validation, verifier attestation, DCQL, and ISO/IEC
  18013-7 Annex C integration. `OpenId4VpProtocolClient` covers the wallet's requests to the verifier, i.e. fetching
  the request object and posting the authorization response (see
  [Client-Side HTTP Exchanges](#client-side-http-exchanges)).
- `vck-openid/src/commonMain/kotlin/at/asitplus/wallet/lib/oidvci`
  OpenID4VCI wallet and issuer behavior: `OpenId4VciClient`, `OpenId4VciServer`, `ProofValidator`, credential scheme
  mapping, credential request creation, proof validation, encryption handling, and `OpenId4VciProtocolClient` for the
  wallet's requests to the credential issuer (see [Client-Side HTTP Exchanges](#client-side-http-exchanges)).
- `vck-openid/src/commonMain/kotlin/at/asitplus/wallet/lib/oauth2`
  OAuth2 authorization server/client helpers, token generation/verification, DPoP, client authentication, PAR, and
  authorization service strategy interfaces. `OAuth2ProtocolClient` implements the client side, including DPoP proofs
  and nonces and attestation-based client authentication (see [Client-Side HTTP Exchanges](#client-side-http-exchanges)).
- `vck-openid/src/commonMain/kotlin/at/asitplus/wallet/lib/rqes`
  RQES and CSC authorization/signature request integration built on top of OAuth2/OpenID4VP.

Refactor here when changing protocol state, request/response construction, validation policy, proof handling, or
client/server OAuth2 behavior. Keep raw HTTP client/server mechanics out of this module; use callback abstractions
for remote resource retrieval and transport-specific integration. The wallet-side OAuth2, OpenID4VCI and OpenID4VP
clients do not send requests at all, but return `HttpExchange`s; the server-side results convert to
`PreparedHttpResponse`s (see [Server-Side HTTP Responses](#server-side-http-responses)).

### `vck-openid-ktor`

`vck-openid-ktor` adapts `vck-openid` protocols to Ktor clients and wallet HTTP flows. It should be a transport
module, not a second implementation of the protocol.

Important areas:

- `vck-openid-ktor/src/commonMain/kotlin/at/asitplus/wallet/lib/ktor/openid`
  Ktor-backed OpenID4VCI and OpenID4VP clients, shared HTTP-client configuration and error mapping, plus remote
  credential-metadata retrieval. `OAuth2KtorClient`, `OpenId4VciKtorClient`, `OpenId4VpKtorHolder` and
  `RemoteOAuth2AuthorizationServerAdapter` only send the requests of the exchanges of `OAuth2ProtocolClient`,
  `OpenId4VciProtocolClient` and `OpenId4VpProtocolClient` (`execute` in `HttpClient.kt`), and run the exchanges of
  each flow in order; they contain no protocol logic and no DPoP handling. Received credentials are only decoded
  (`OpenId4VciClient.decodeCredentialResponse`), and are validated and stored by the wallet's `HolderAgent`, not by
  the Ktor client: `CredentialIssuanceResult.Success.prepareCredentialStorage` hands each `ReceivedCredential` to
  `HolderAgent.prepareCredentialStorage`, see *Validation*. `RemoteOAuth2AuthorizationServerAdapter` loads the user
  info for `OpenId4VciServer` by token introspection at the remote authorization server, or with a deployer-supplied
  `LoadOidcUserInfoFun`.

Put Ktor engine selection, request execution, response body handling, cache policy, and Ktor-specific test doubles
here. Non-success responses are `HttpErrorResponseException` instances (defined in `vck-openid`, so that exchanges
can fail with them too) carrying OAuth errors, RFC 9457 problem details, and the raw body; reuse the shared client
setup for that. If a rule must also apply without Ktor, move that rule down into `vck-openid`.

### `vck-longfellow`
`vck-longfellow` provides an ISO mDoc Zero-Knowledge Proof (ZKP) backend for VC-K using the 
[Multipaz Longfellow](https://github.com/openwallet-foundation/multipaz/tree/main/multipaz-longfellow?utm_source=gemini) 
library. Once registered with `IsoMdocZkBackendRegistry`, VC-K can seamlessly delegate ISO mDoc ZKP operations to this 
module.

Important areas:
- `vck-longfellow/src/commonMain/kotlin/at/asitplus/wallet/lib/zk/iso/LongfellowBackend.kt`
  Implements `IsoMdocZkBackend`, defining supported `ZkSystemSpec` options and providing parameter serializers. It 
  handles proof creation and loading via its `generate` and `load` methods to produce verifiable `IsoMdocZkProof` 
  instances.


### `vck-ios`

`vck-ios` is the Swift-facing bridge for iOS apps, built into `VckIos.xcframework` that exports all VC-K modules and
Signum, and distributed as the Swift package defined in the root `Package.swift`. It has iOS targets only, uses
[SKIE](https://skie.touchlab.co/) for Swift interop, and is not published to Maven.

Important areas:

- `vck-ios/src/iosMain/kotlin/at/asitplus/wallet/ios`
  Adapters from Apple framework types to Signum and VC-K (`SignerAdapter` and `KeyMaterialAdapter` for `SecKey`,
  `CertificateAdapter` for `SecCertificate`, `ByteArrayBridge` for `NSData`), Swift-friendly builders for agents with
  many constructor parameters (`HolderAgentBuilder`, `OpenId4VpHolderBuilder`), Kotlin defaults and `Duration`
  conversions Swift can not express (`KotlinDefaults`, `SwiftBridgeDefaults`, `ValidationBridge`, `DurationBridge`),
  `HttpExchangeBridge` to send the requests of `HttpExchange`s with `URLSession`, `SuspendFunctionBridge` to call
  Kotlin suspend lambdas from Swift, and `JoseCodec`, `CoseCodec` and `JwsCompactCodec` to encode and decode any
  serializable type, also as payload of a compact JWS.
- `Sources/VckIosSwift`
  The Swift target `VckIosSwift` of `Package.swift`, which re-exports `VckIos`, for what Kotlin can not export:
  initializers and factories with Swift default arguments (`OpenId4VciClientAdapter`, `ValidationPolicy.create`,
  `OAuth2Client.create`, ...), `HttpExchange.run(as:)` with `URLSessionTransport`, `SwiftCredentialStore` with its
  `SubjectCredentialStoreAdapter`, `SwiftSuspendFunction0`-`2` for Kotlin suspend callbacks, and
  `kotlinValue` to unwrap `KmmResult`s, next to `swiftResult(as:)` of KmmResult itself.

Keep protocol and credential logic out of this module: it only adapts existing VC-K APIs for Swift callers. Add Apple
framework adapters here rather than in the other modules.

### Data-Class Modules

Use data-class modules for published wire models and serializers:

- `openid-data-classes`
  OpenID/OAuth2/OIDC, DCQL, DCAPI, token status list, and related wire models. Also owns the complete ISO mDoc
  CBOR/COSE model in `at.asitplus.iso`: device request/response, `MobileSecurityObject`, session transcript and
  OpenID4VP handover, the ZKP request types, and the rules of a `DeviceRequest` over `IsoMdocCredential`, like those
  of a DCQL query in `at.asitplus.openid.dcql`.
- `csc-data-classes`
  Cloud Signature Consortium REST API v2.* models.
- `etsi-data-classes`
  ETSI TS 119 602 models.
- `rfc3986-uri-syntax`
  RFC 3986 URI parsing/value types.
- `sd-jwt-type-metadata`
  SD-JWT VC type metadata models.

When adding or changing wire fields, match specification names exactly with `@SerialName`, keep defaults aligned with
the spec and existing serialization behavior, and add deterministic serialization round-trip tests in `commonTest`.
For data classes that contain arrays or collections with content-sensitive semantics, check whether explicit
`equals`/`hashCode` is needed.

JOSE headers and JWT claims are modelled by use case in `at.asitplus.wallet.lib.jws`, COSE headers by standard in
`at.asitplus.iso` and `at.asitplus.wallet.lib.cbor`, all in `openid-data-classes` and implementing Signum's
`JwsHeader`, `JwtPayload` and `CoseHeader`. The header type and the payload type together identify the use case. A
use case gets its own header type when its specification adds header members, or when its payload type cannot tell it
apart from other messages:

- Most JWS share `JwsHeaderRfc7515`, as their payload types differ. `JwsHeaderOpenId4VciProof` exists because a key
  proof adds `key_attestation` to the header (OpenID4VCI 1.0, Appendix F.1).
- `CoseHeaderMdoc`, `CoseHeaderStatusList` and `CoseHeaderWrprc` each have their own type, as all three sign a
  `ByteArray` payload: `CoseHeaderStatusList` is what tells a status list token apart from other COSE messages.

A claims class has the claims of its use case as constructor properties, and returns `null` for the registered claims
of `JwtPayload` its use case does not have. Claims the specification marks REQUIRED are not nullable, so a token
lacking one does not decode: the protocol code that decodes it maps that failure to the error of its protocol, e.g.
`invalid_dpop_proof`, as `RequestInfo` and `ProofValidator` do.

## Cross-Cutting Concepts

### Digital Credentials API Integration

The Digital Credentials API is a transport for multiple presentation protocols. Wallets use `DcApiHolder`; relying
parties use `DcApiVerifier`. They dispatch OpenID4VP and ISO/IEC 18013-7 Annex C while sharing the core holder/verifier
operations. Keep the returned `DcApiPreparationState` through matching, consent, and finalization instead of
duplicating protocol dispatch or reconstructing state in application code.

Relying parties describe a DC API request with `DcApiRequestOptions`: a typed `RequestedPresentation` or a raw DCQL
query or ISO `DeviceRequest` (`DcApiPresentationRequest`), with only the parameters the DC API supports. `DcApiVerifier`
builds the request of each offered protocol only if it is offered, a typed one directly as DCQL and as ISO
(`RequestedPresentation.toDeviceRequest()`, with purpose hints), and checks every combination before creating any nonce,
key, or stored request. The registration certificate (WRPRC) is given once, as `RelyingPartyRegistrationCertificate`,
whose JWT goes into `verifier_info` and whose CWT into `euWrprc`. If `DcApiVerifier` authenticates the reader, i.e. its
key material has a certificate and the request exactly one expected origin, it signs `readerAuth` for each document
request, and with a `deviceRequestInfo` `readerAuthAll` too, the only signature covering it. Otherwise wallets see the
use cases as unauthenticated.

OpenID4VP request construction shared by redirect and DC API transports belongs in `OpenId4VpRequestFactory`.
Transport-specific request-object claims, response codecs, origin checks, encryption, and ISO session-transcript
calculation remain in `vck-openid`. A direct ISO Device Retrieval response is a `DeviceResponse`, not an OpenID4VP
`vp_token`; do not merge those response paths merely because both can travel through the DC API.

Platform-neutral request/response models and codecs belong in `openid-data-classes`. Android `Bundle` conversion,
Apple framework objects, activity/extension lifecycle, and other SDK-specific adaptation stay in wallet applications.
In particular, do not add Android or Apple framework dependencies to VC-K for DC API integration; generic Apple
framework adapters (keys, certificates) live only in `vck-ios`. The iOS-specific
pre-request summary is a serializable wire model rather than an Apple framework type, so it remains common code while
being explicitly named `IosDcApiMdocPreRequestSummary`.

### Credential Schemes and Metadata

Credential identity is representation-specific. Implement `VcJwtCredentialScheme`, `SdJwtCredentialScheme`, or
`IsoMdocCredentialScheme` so the applicable `vcType`, `sdJwtType` (`vct`), or ISO `docType`/namespace is non-null by
construction.
Stored credentials persist the non-null `SubjectCredentialStore.StoreEntry.schemeIdentifier`, then resolve the full
scheme when needed; applications must migrate older serialized entries at their persistence boundary instead of
making the core identifier nullable again.

A scheme is either defined in code or derived from an SD-JWT Type Metadata document. Code-defined schemes register
through `LibraryInitializer.registerExtensionLibrary()`. Metadata-derived schemes come from
`SdJwtTypeMetadata.toCredentialScheme()`, which picks the representation from the document's `vck` extension
(`SdJwtTypeMetadataVckExtensions`: `format` plus `vcType`/`isoDocType`/`isoNamespace`, defaulting to SD-JWT) and
produces an `ExtractedVcJwt`/`ExtractedSdJwt`/`ExtractedIsoMdocCredentialScheme`. Both paths coexist by design; do not
replace one with the other. ISO metadata claim paths must already include their namespace; the derived scheme
sets `isoClaimPathsAreQualified` so both required-claims validation and issuer configurations preserve them unchanged.
Code-defined ISO schemes can opt in too; otherwise relative paths are qualified with `isoNamespace`. Likewise, VC-JWT
metadata claim paths must start at the root of the VC (e.g. `["credentialSubject", "given_name"]` or `["issuer"]`), and
the derived scheme sets `vcJwtClaimPathsAreQualified`; otherwise relative paths are qualified with `credentialSubject`.

Every scheme states with `CredentialScheme.holderKeyBinding` whether its credentials are bound to a holder key:
`REQUIRED` by default, also for fallback schemes and for metadata documents without `holderKeyBinding` in their `vck`
extension, or `OPTIONAL` or `NONE`. It applies to all representations.
`IssuerAgent` enforces it for every credential, and `OpenId4VciServer` decides with it whether to list proof types in
its metadata, and whether a credential request needs a proof, may have one, or must not have one. OpenID4VCI metadata
can't express an optional proof (8.2), so an `OPTIONAL` binding is offered like a `REQUIRED` one: wallets following the
metadata send a proof, and the server also accepts a request without one.

`AttributeIndex` coordinates scheme lookup, resolving from its registered `schemeSet` first, then through the
registries, then through a fallback scheme. `CredentialMetadataRegistry` is its extension boundary:

- `StaticCredentialMetadataRegistry` in `vck` resolves bundled, optionally integrity-pinned SD-JWT Type Metadata and
  can preload self-contained documents.
- `RemoteCredentialMetadataRegistry` in `vck-openid-ktor` resolves configured metadata documents over HTTP using
  `KtorSdJwtTypeMetadataDocumentRetriever` and the document's cache and integrity rules.
- Unknown identifiers fall back to representation-specific schemes so parsing does not depend on a globally known
  credential catalogue.

Register registries and custom ISO serializers through `LibraryInitializer`. Keep HTTP retrieval out of `vck`, and
keep metadata models and inheritance/integrity logic in `sd-jwt-type-metadata`. Registration updates use atomic
copy-on-write collections; preserve that property when adding global scheme or serializer registries because tests and
applications may initialize credential libraries concurrently.

### Multiplatform Stack

VC-K is designed around Kotlin Multiplatform constraints. Common code uses
[kotlinx-serialization](https://github.com/Kotlin/kotlinx.serialization) for JSON and CBOR,
[kotlinx-datetime](https://github.com/Kotlin/kotlinx-datetime) for date/time values, and
[Napier](https://github.com/AAkira/Napier) for logging. The core library also includes a multiplatform ZLIB service
with native parts; see `ZlibService`.

Some platform-sensitive building blocks live in separate repositories. [KmmResult](https://github.com/a-sit-plus/kmmresult)
is used instead of Kotlin's inline `Result` for Swift-friendly public APIs, and
[Signum](https://github.com/a-sit-plus/signum) provides crypto, ASN.1, JOSE, and COSE types.

The primary application entry points are `HolderAgent` and `IssuerAgent`, following the
[W3C VC Data Model](https://w3c.github.io/vc-data-model/) nomenclature. Verifiers validate with `CredentialValidator`.

### Credential Formats

VC-K supports three main credential families:

- W3C VC as JWT (`PLAIN_JWT`)
  `credentialSubject` is handled as `JsonElement`.
- SD-JWT VC
  Selective disclosure logic centers around `SelectiveDisclosureItem`, `SdJwtSigned`, and presentation factories.
- ISO mDoc / mDL
  CBOR/COSE-backed structures use types such as `IssuerSignedItem`, `Document`, `DeviceRequest`, and
  `MobileSecurityObject`. ISO version and digest fields use typed values while serializers preserve the specified
  CBOR representation.

Claim paths are OpenID4VP claims path pointers (`DCQLClaimsPathPointer`, OpenID4VP 1.0 §7), and processing one yields
`DCQLSelectedClaim`s at concrete paths. `OpenId4VciClaimsPathPointer`, `SdJwtTypeMetadataClaimInformationPath`, and
`WrpClaimPathSegment` are the wire types of their modules. ISO mDoc data elements are `MdocClaimReference`s (name space
and data element identifier), never paths. Verifiers request credentials as `RequestedCredential.SdJwt`, `VcJwt`, or
`Mdoc`, each with a `ClaimSelection` of `JsonClaimReference`s (VC-JWT paths from the root of the VC) or
`MdocClaimReference`s, combined into a `RequestedPresentation` of `RequestedCredentialSet`s;
`CredentialPresentationRequestBuilder` turns them into a DCQL query, and `RequestedPresentation.toDeviceRequest()` into
an ISO `DeviceRequest` of ISO/IEC FDIS 18013-5:2026: credential sets become use cases, claim alternatives become
alternative data elements, `multiple` becomes `uniqueDocSetRequired = false`, and trusted authorities become
`issuerIdentifiers`. A request with any of these has version 1.1 and use cases, a simple one has version 1.0. Both
reduce to the same helpers in `openid-data-classes` (`ItemsRequest.ofCombinations`, `DeviceRequest.forUseCases`),
which the DCQL to ISO conversion (`toIso180137AnnexCDeviceRequest`) uses too. The deprecated
`RequestOptionsCredential` only converts to a `RequestedCredential` (`toRequestedCredential`). Read the claims and
disclosures of an SD-JWT through `SdJwtDecoded`. Do not add JSONPath: no implemented specification uses it, and
draft-ietf-oauth-sd-jwt-vc-19 §5.6.1.2 rejects it for its complexity and security concerns.

Feature work often needs tests across at least one core agent flow and one protocol flow. For example, a disclosure
selection change may touch `vck` DCQL matching and `vck-openid` OpenID4VP response validation.

### Presentation Pipeline

Credential matching and response creation are independent of the transport that asked for them:

```text
CredentialPresentationRequest (DCQL or ISO Device Retrieval)
    -> Holder.matchPresentationRequestAgainstCredentialStore()
    -> CredentialMatchingResult
    -> user-selected CredentialPresentation
    -> Holder.createPresentation()
    -> PresentationResponseParameters
    -> OpenID4VP vp_token or direct ISO DeviceResponse
```

Wire/query models live in `openid-data-classes`; matching, submission validation, and presentation creation live in
`vck`; OpenID protocol projection and validation live in `vck-openid`. Keep the request and its typed matching result
together through user selection so repeated ISO document requests and DCQL submission rules are not lost: both holder
matching results hold their request, and offer its choices (`HolderDCQLQueryMatchingResult.credentialSets`,
`HolderIsoDeviceRetrievalQueryMatchingResult.useCases`) and a `toSubmission` of the chosen ones.

ISO Device Retrieval follows the module split of DCQL. The rules of a `DeviceRequest` (use cases, alternative data
elements, issuer identifiers) live in `openid-data-classes` (`DeviceRequestMatching.kt` in `at.asitplus.iso`), over
`IsoMdocCredential`, the counterpart of `DCQLCredential`: matching (`findDocRequestMatches`, keeping a failure per
credential and document request), the use cases (`checkUseCaseRequirements`), the exact disclosure a holder submits
(`ItemsRequest.checkDisclosure`), and the verifier's response check (`checkAcceptedDocuments`). Change them there for
both sides at once. Document requests are identified by `DocRequestId`, their position in `docRequests`, above the
wire only: `UseCase.documentSets` keeps the CDDL's unsigned integers. In `vck`, `DeviceRequestAdapter`, the
counterpart of `DCQLQueryAdapter`, only adapts stored credentials and response documents to `IsoMdocCredential`
(computing the authority key identifiers of their `x5chain`), and turns a submission into `IsoPresentationParameters`
with their ZK metadata.


### ISO mDoc Zero-Knowledge Proofs

ZKP support is currently request-side plumbing plus a compatibility gate; there is no proving backend. Keep that
layering when adding one:

- `ZkRequest` is the native ISO/IEC 18013-5 request shape and used for zkp proof generation and verification. `DCQLIsoMdocZkCredentialQuery` with
  `DCQLIsoMdocZkSystemType` the OpenID4VP/DCQL one (which is eventually converted to a `ZkRequest`)
- `ZkSystemParamRegistry` maps a ZK system name and param key to a serializer so `ZkSystemSpec.params` can be
  deserialized. Each proving system registers its own params, using the same atomic copy-on-write registration as the
  scheme registries.
- `vck` carries the requested ZK parameters as `ZkMetadata` through `IsoPresentationParameters`, which rejects
  metadata that does not fit the selected credential. A proving backend belongs behind `ZkMetadata` and
  `VerifiablePresentationFactory`.
- `IsoMdocZkEngine` routes proof generation and loading into a verifiable `IsoMdocZkProof` to registered backends. 
  During generation, the requested system specifications are alternatives: the selected backend chooses one for 
  proof generation. During loading, the document's ZkSystemSpec ID must match exactly one zkSystem specification from
  the request before a backend is selected.
- For proof generation, backend matching is intentionally partial. `IsoMdocZkBackend.supports(candidate)` requires every
  parameter explicitly present in the candidate to equal the corresponding backend-supported value. Parameters omitted 
  by the verifier are unconstrained and may be supplied by the backend's supported specification.
- `IsoMdocZkBackend.system` identifies the parameter-serializer namespace used by `ZkSystemParamRegistry`, while
  `ZkSystemSpec.system` identifies the protocol-level proving system. Implementations should keep these identifiers
  aligned for a single-system backend; backends supporting multiple systems must ensure their advertised specs and
  serializer namespace remain compatible.
- The default selection strategy is intentionally simple. Applications that register multiple compatible backends
  should provide an explicit `SelectionStrategy`.
- When ZK is optional, presentation creation may fall back to a plain mDoc if proof generation fails. Required ZK
  requests propagate the generation error. A loaded `IsoMdocZkProof` retains the session transcript and backend-specific
  verifier state needed by its later `verify()` call.
- `IsoMdocZkBackendRegistry.Default` and `ZkSystemParamRegistry` are application-wide registries. Custom backend
  registries do not isolate the global parameter serializers, so applications must avoid incompatible serializers for
  the same system and parameter key.
- OpenID4VCI deliberately rejects the `mso_mdoc_zk` credential format in issuer metadata. Do not re-add it to make ZK
  presentations work; ZKP is a presentation concern.

### Trust and Protocol State

ETSI List of Trusted Entities wire models stay in `etsi-data-classes`; `LoTEFilterService` and certificate trust
checks live in `vck`. Holder store entries retain the credential issuer certificate needed by trust consumers. Keep
trust policy out of the serializers and extract certificates per credential format rather than treating a response as
having one issuer.

Protocol-owned presentation challenges flow through `NonceService` and `NonceChallengeVerifier`; OpenID4VP verifiers
consume the nonce together with the request a response answers, see *OpenID4VP Verifier Responses*. Reuse these
boundaries rather than adding protocol-specific nonce maps or validating only values echoed by the caller.

Credential issuance and status-list publication are also separate responsibilities. `IssuerAgent` asks an optional
`StatusListAgent` for a status reference, while `IssuerCredentialStore` records issued credentials and
`ReferencedTokenStore` owns status-list indices, identifiers, and revocation state. Keep custom persistence adapters at
those interfaces instead of coupling status-list generation back to credential signing.

### Validation

Every artifact a party receives is validated in `vck/.../lib/validation` into a `ValidationReport`: a tree of named
checks, each a `CheckOutcome` (passed, failed with its cause, blocked by a failed prerequisite, or not applicable),
whose `decision` is derived from the checks, the children, and a `ValidationPolicy` by the pure rules in
`ValidationRules.kt`. A result holds the report next to the validated value, which is present only if the report is
accepted, so an unverified value is never exposed as validated. Where a user may continue after seeing the report, the
result also carries the value as untrusted or unaccepted, e.g. `CredentialValidationResult.unacceptedCredential` for
a credential that only fails checks the policy may relax (`isIntactCredential`), which
`HolderAgent.storeAfterUserConsent` stores after `prepareCredentialStorage`. Rules to keep:

- One validator per artifact kind: `CredentialValidator` for credentials and presentations, `StatusValidator` for
  status list tokens, `RelyingPartyValidator` for WRPACs, WRPRCs and client identifier prefixes,
  `KeyAttestationValidator`, `ClientAttestationValidator`, and `IssuerMetadataValidator`. They live in `vck`, also for
  artifacts of `vck-openid` protocols, as the trust checks are internal to `vck`; the protocol checks its own parts,
  e.g. nonces and proofs of possession, and passes their outcomes in.
- Trust is configured as anchors per artifact kind, and for credentials per credential type
  (`CredentialTrustAnchors`), never as an injected verification function that hides its anchors. A missing source
  of trust blocks the check, and `TrustPolicy.RequireAuthorizedSigner` then rejects (fail closed).
- The policy relaxes only trust, status, and timeliness of the artifact, and whether a standalone credential has to
  contain the claims its type requires; parsing, signatures, holder binding and the time of holder proofs, nonces, and
  audiences are never relaxed. A status is resolved only for an artifact that is valid otherwise
  (draft-ietf-oauth-status-list-21, 8.3); missing claims do not make a credential invalid as a token.
- The claims a credential type requires come from its metadata, selected by the type signed into the credential
  through a `RequiredClaimsResolver`, by default the `CredentialMetadataRegistry`s and the schemes of
  `AttributeIndex`. A type without metadata blocks `requiredClaims`, it never passes as a type without required claims.
  A registered scheme supplies metadata even with empty or entirely optional claim descriptions; it then declares
  no mandatory claims and the check passes. Presentations disclose selectively, so the check does not apply to
  presented credentials.
- A received credential is validated once, by the `HolderAgent` that stores it, with its validator and bound to a
  proof key of its request (`expectedHolderKeys`, OpenID4VCI 1.0, 8.3): protocol clients only decrypt and decode it
  into a `ReceivedCredential`, and one that can not be decoded is prepared as rejected (`HolderAgent.rejectUndecodable`)
  instead of failing its batch. A credential whose issuer requires no key binding (OpenID4VCI 1.0, 12.2.4) is
  validated under `HolderBindingPolicy.RequireNoKey`, which still runs and rejects every holder-bound credential. The
  stored credential is the validated one, e.g. the `IssuerSigned` decoded from the issuer's bytes, which keeps every
  signed byte.
- Legacy entry points (`HolderAgent.storeCredential`, `ProofValidator.validateProofExtractSubjectPublicKeys`,
  `AttestationBasedClientAuthenticationService.authenticateClient`, `AuthorizationRequestValidator`, the legacy
  results of the OpenID4VP verifiers) delegate to the new validation under a compatibility policy or the configured
  policy, and project their old results from the report, so there is one implementation of every rule.
- Every enforced rule cites its source inline in the KDoc next to it (spec, version, section). Reports carry causes,
  so exception messages must not contain claim values, disclosures, or keys.
- Known limitations: trust is evaluated by walking the transported chain, without RFC 5280 path building,
  `pathLenConstraint`, `keyUsage`, or certificate revocation; ZK mdoc presentations are validated like plain mdocs.

### OpenID4VP Verifier Responses

`OpenId4VpVerifier` and `DcApiVerifier` let `AuthnResponseProcessor.consume()` process every authorization response,
then continue with their transport checks and the validation of the `vp_token`. Rules to keep:

- A response correlated with its request (by `state`, or by `externalId` over the DC API) ends that request before
  anything that can fail: the request is removed from the store, its nonce consumed, and its ephemeral encryption key
  removed. Authorization responses are not retryable, so a second response to the request finds none. This relies on
  `MapStore.remove` being atomic, also in custom stores.
- An authorization error response of the wallet is a processed outcome (`AuthnResponseResult.Error`) and ends the
  request like a presentation (`AuthnResponseResult.Success`); both are answered with `directPostHttpResponse()`.
  `validateAuthnResponse` fails only for responses that have not been processed: malformed, not correlated, or
  violating the protection or transport the request requires.
- Transport checks (no DC API response to `OpenId4VpVerifier`, the calling origin in the `expected_origins` of a
  signed DC API request) apply to errors as well, so they stay outside of the `vp_token` validation.
- `direct_post.jwt` and `dc_api.jwt` accept a plaintext response only for an error, where OpenID4VP 1.0 allows it
  (8.3.1, A.4), never for a `vp_token`.

### Client-Side HTTP Exchanges

The wallet-side OAuth2, OpenID4VCI and OpenID4VP clients in `vck-openid` never send HTTP requests themselves, so they
work with any HTTP stack. Code is placed by where its output goes:

- Everything inside a request or response body stays in the parameter builders `OAuth2Client` and `OpenId4VciClient`,
  and in `OpenId4VpHolder` and `RequestParser` for OpenID4VP: PKCE, JAR, scope and authorization details, credential
  request proofs, key attestations, encryption, request object parsing and decryption, presentations. The proof
  creators take the key of every credential request, also of a retry, from a `ProofKeySupplier`, as a key may be in
  only one key attestation (TS3, 2.2.2.1).
- Everything that ends up in an HTTP header or depends on HTTP responses lives in `OAuth2ProtocolClient`,
  `OpenId4VciProtocolClient` and `OpenId4VpProtocolClient`: `Authorization`, DPoP proofs and nonces, client
  attestation and its PoP, attestation challenges, retries, and response parsing, e.g. the `redirect_uri` in the
  verifier's answer to an authorization response.

Each call of the protocol clients returns an `HttpExchange` (`vck-openid/.../lib/HttpExchange.kt`). The caller calls
`next()`, sends each request it gets (`HttpStep.Send`), and passes the response back, until the exchange is done. The
caller also runs the exchanges of a flow in order (metadata, authorization, token, nonce, credential; or request
object, then the authorization response after the user's consent); the Ktor clients are such callers. Every request
is one of the kinds of `ProtocolRequest`, and the KDoc of each method lists the kinds, order and retry limit of its
exchange, e.g. `([AttestationChallenge] Token){1,3}`.

Rules to keep when changing these clients:

- A new kind of HTTP request needs a new `ProtocolRequest` subclass and a sequence test; the exhaustive `kinds()` in
  `ExchangeTestUtils.kt` fails to compile until the tests handle it.
- Build a request body once per exchange, and only rebuild headers for retries: the PKCE verifier and the signed JAR
  must not be consumed or created twice.
- DPoP nonces are kept per origin and per role: nonces from the authorization server for requests with client
  authentication, nonces from resource servers (credential issuer, userinfo, the nonce endpoint) for requests with an
  access token. RFC 9449 9. says they "are different and should not be confused with one another", even on one
  origin. Attestation challenges are single-use.
- Load the client attestation, and check its key, before any request of an attempt, so that a request that cannot
  authenticate is never sent.
- Check what a server's answer asks the wallet to do in the protocol client, so the check applies with every HTTP
  stack: the verifier's `redirect_uri` must be an absolute `https` URI.
- Send form bodies as `application/x-www-form-urlencoded` without a `charset` parameter, which the media type does not
  define and some strict servers reject.

### Server-Side HTTP Responses

The server side (authorization server, credential issuer, OpenID4VP verifier) is the counterpart: its methods return
protocol results, and `toHttpResponse()` converts each result into a `PreparedHttpResponse` (status, headers, encoded
body, `vck-openid/.../lib/PreparedHttpResponse.kt`) that integrators write out unchanged with any HTTP server stack.
The same placement rule applies: whatever decides the status or ends up in a header belongs to `vck-openid`, not to
the integrator's controllers, e.g. `Cache-Control: no-store`, `DPoP-Nonce`, `OAuth-Client-Attestation-Challenge`,
`WWW-Authenticate`, content types and the content negotiation of signed issuer metadata.

- Success converters live next to the results: `oauth2/AuthorizationServerResponses.kt`,
  `oidvci/OpenId4VciServerResponses.kt` (and `OpenId4VciServer.metadataHttpResponse`, which signs), and
  `openid/OpenId4VpVerifierResponses.kt`.
- Errors convert in `oauth2/OAuth2ErrorResponses.kt`, with two converters, because the same error code needs another
  status at a resource endpoint: `OAuth2Exception.toHttpResponse()` for authorization server endpoints (400), and
  `toResourceServerHttpResponse(authorizationHeader)` for endpoints accessed with an access token (credential,
  userinfo), which answers token and DPoP errors with 401 and `WWW-Authenticate`. Throwables that are not
  `OAuth2Exception`s are the integrator's.
- `WWW-Authenticate` carries only the error code, never the description, which may contain the access token.
- Server methods keep their results; a new response header or status is a change of the converter, with a test of
  its status, headers and body. The test fixtures (`AuthorizationServerFixture`, the mock verifiers) answer through
  the converters, so the protocol clients are tested against them end to end.

### Key Material and Crypto

VC-K uses Signum for crypto, ASN.1, JOSE, and COSE types. Do not introduce parallel crypto representations unless an
external API requires an adapter. Application-facing signing hooks usually flow through `KeyMaterial`, `Signer`, or
specific signing/verification function types.

A holder may bind every credential to its own key. `HolderAgent` and `VerifiablePresentationFactory` find the key of a
credential with a `HolderKeyResolver`, from the key the credential is bound to (`StoreEntry.holderKey()`), and sign
each presentation with it, e.g. the KB-JWT with the key in `cnf` (SD-JWT VC, 2.2.2.3). `HolderKeyResolver.single`
serves a holder with one key.

A VC-JWT is bound to a key only through a `did:key` in `sub`; any other subject identifier, including a JWK
thumbprint, is no key binding, and `StoreEntry.holderKey()` is `null` for it. Credential validation checks the binding
with that same key: under `HolderBindingPolicy.RequireExpectedKey`, the key of the `did:key` has to be one of the
expected keys, so a VC-JWT with another `sub` is rejected, while `HolderBindingPolicy.RequireNoKey` accepts it as
unbound. Storage checks that the holder's `HolderKeyResolver` resolves the key the credential is bound to, and a
presentation is signed with the key resolved from it.

Use `KmmResult` for public multiplatform APIs that need Swift-friendly result handling. Avoid replacing it with
Kotlin's inline `Result` in public APIs. Use `catching` to produce `KmmResult`, and `catchingUnwrapped` when an internal
Kotlin `Result` is sufficient. Both let fatal exceptions and cancellation bubble up.

### Dependency Injection Style

Many public classes use constructors with defaulted parameters as lightweight dependency injection. This is deliberate
for multiplatform use and testability.

When adding behavior:

- Prefer adding optional constructor parameters with defaults over breaking existing constructors.
- Preserve `@JvmOverloads` on public constructors with defaults and public methods with default parameter values,
  so the same API remains usable from Java.
- Pass arguments by name in production code and tests when calling constructors with many parameters.
- Keep new callbacks small and platform-neutral in `commonMain`.
- Do not make a transport-specific type part of a core or protocol constructor unless the module already depends on
  that transport layer.

## Implementing Features

Use this sequence for most changes:

1. Identify the layer:
   wire model, core credential behavior, OpenID/OAuth2 protocol behavior, or Ktor transport.
2. Add or update the model in the lowest correct module.
3. Implement behavior in the module that owns the state machine or credential operation.
4. Add focused tests at the same layer, then add an integration-style protocol test if behavior crosses modules.
5. Update `CHANGELOG.md` for user-visible API, behavior, or wire-format changes.

Common starting points:

- Credential issue/present/verify behavior:
  `vck/src/commonMain/kotlin/at/asitplus/wallet/lib/agent`
- Credential, presentation, and artifact validation:
  `vck/src/commonMain/kotlin/at/asitplus/wallet/lib/validation`
- DCQL matching:
  `vck/src/commonMain/kotlin/at/asitplus/wallet/lib/procedures/dcql`
- ISO Device Retrieval matching and response creation:
  `vck/src/commonMain/kotlin/at/asitplus/wallet/lib/procedures/iso` and
  `vck/src/commonMain/kotlin/at/asitplus/wallet/lib/agent/PresentationResponseCreator.kt`
- Credential scheme resolution:
  `vck/src/commonMain/kotlin/at/asitplus/wallet/lib/data/{AttributeIndex,CredentialMetadataRegistry}.kt`
- Trust-list evaluation:
  `vck/src/commonMain/kotlin/at/asitplus/wallet/lib/etsi`
- OpenID4VP:
  `vck-openid/src/commonMain/kotlin/at/asitplus/wallet/lib/openid`
- OpenID4VCI:
  `vck-openid/src/commonMain/kotlin/at/asitplus/wallet/lib/oidvci`
- OAuth2/DPoP/PAR/client authentication:
  `vck-openid/src/commonMain/kotlin/at/asitplus/wallet/lib/oauth2`
- Wallet-side OAuth2/OpenID4VCI requests without Ktor:
  `vck-openid/src/commonMain/kotlin/at/asitplus/wallet/lib/{HttpExchange.kt,oauth2/OAuth2ProtocolClient.kt,oidvci/OpenId4VciProtocolClient.kt}`
- Ktor clients/wallet transport:
  `vck-openid-ktor/src/commonMain/kotlin/at/asitplus/wallet/lib/ktor/openid`

## Refactoring Guidelines

Preserve module boundaries. A common refactoring mistake is to move behavior down into a data-class module because the
types are there. Instead, keep data modules small and move shared behavior to the lowest behavior module that has the
right dependencies.

Preserve public API shape unless the change is explicitly intended to be breaking. Public classes often expose many
constructor parameters and default values; changes there affect JVM, Android, and Swift callers.

Treat deprecated declarations as migration surface, not architecture to copy. Before extending one, inspect its
replacement and `CHANGELOG.md`; major-version development may remove APIs deprecated in the preceding release. Add a
useful `ReplaceWith` and migration note when a compatible replacement exists.

Keep serialization stable. Protocol and credential data classes are wire contracts. If a property rename is needed,
check `@SerialName`, default values, custom serializers, and existing round-trip tests before changing Kotlin property
names. Prefer typed domain values such as Signum digests, typed JOSE/COSE objects, and semantic versions while keeping
the specification's exact wire representation in the serializer.

Keep platform assumptions out of `commonMain`. JVM-only dependencies belong in `jvmMain` or `jvmTest`; Android and iOS
specific behavior must stay in the matching source set or behind a common abstraction.

Prefer symbol-aware navigation for large Kotlin refactors. There are many similarly named request and response types
across OpenID, DCAPI, CSC, RQES, and VC-K core packages.

## Testing and Verification

Tests use TestBalloon with Kotest assertions. Put credential and serialization tests in `commonTest` when possible so
they exercise all configured platforms. Use `jvmTest` for fast local feedback and JVM-only dependencies.

Every module's `commonTest/kotlin/TestConfig.kt` runs tests concurrently. Tests therefore must not depend on global
mutable state being theirs alone: register schemes, metadata registries, and serializers through the atomic
registration paths, and do not reset global registries from a test.

If tests require serial execution of test cases, use `matrixConfig` to specify execution mode `Sequential`.
This will execute tests in the order the are defined in code.

This project relies on TestBalloon with [matrix testing](https://github.com/a-sit-plus/testballoon-addons#matrix-testing):
* Don't `repeat` tests and inject random data in iteration. Instead, use real `property` testing capabilities of
  `matrixSuite` tests, with proper `Arbs`. This enables reproducible replays to debug failing tests.
* Don't `collection.forEach { test(…) {…} }`. Use proper data-driven testing, such as `collection.asData test {…}`.
* Use the `compact` feature of `matrixSuite` to collapse deeply nested test suites with many elements to preserve test
  fidelity, but reduce load on the test runner / report generator.

Useful focused tests:

- DCQL adapter behavior:
  `vck/src/commonTest/kotlin/at/asitplus/wallet/openid/dcql/DCQLQueryProcedureAdapterTest.kt`
- Core agent and presentation flows:
  `vck/src/commonTest/kotlin/at/asitplus/wallet/lib/agent/Agent*Test.kt`
- ISO Device Retrieval and Annex C:
  `vck/src/commonTest/kotlin/at/asitplus/wallet/lib/agent/{AgentIsoMdoc*,HolderIsoDeviceRetrieval}Test.kt`,
  `vck/src/commonTest/kotlin/at/asitplus/wallet/lib/procedures/iso/DeviceRequestAdapterTest.kt`,
  `openid-data-classes/src/commonTest/kotlin/at/asitplus/iso/{DeviceRequestUseCases,ItemsRequestCombinations}Test.kt`, and
  `vck-openid/src/commonTest/kotlin/at/asitplus/wallet/lib/openid/{Iso180137AnnexCProtocolTest,IsoMdocDcapiResponseBuilderTest,DcApiVerifierIsoConversionTest,DcApiRequestOptionsTest}.kt`
- OpenID4VP:
  `vck-openid/src/commonTest/kotlin/at/asitplus/wallet/lib/openid/OpenId4Vp*Test.kt`
- OpenID4VCI:
  `vck-openid/src/commonTest/kotlin/at/asitplus/wallet/lib/oidvci`
- Wallet-side OAuth2/OpenID4VCI exchanges without Ktor, against `AuthorizationServerFixture` through `FakeHttpStack`:
  `vck-openid/src/commonTest/kotlin/at/asitplus/wallet/lib/{oauth2/OAuth2ProtocolClientTest,oidvci/OpenId4VciProtocolClientTest}.kt`
- Ktor OpenID clients and wallet flows:
  `vck-openid-ktor/src/commonTest/kotlin/at/asitplus/wallet/lib/ktor/openid`
- Credential metadata:
  `vck/src/commonTest/kotlin/at/asitplus/wallet/lib/data/StaticCredentialMetadataRegistryTest.kt` and
  `vck-openid-ktor/src/commonTest/kotlin/at/asitplus/wallet/lib/ktor/openid/RemoteCredentialMetadataRegistryTest.kt`
- ISO mDoc ZKP wire models:
  `openid-data-classes/src/commonTest/kotlin/at/asitplus/iso/ZkSystemSpecSerializerTest.kt` and
  `openid-data-classes/src/commonTest/kotlin/at/asitplus/iso/ZkDocumentSerializerTest.kt`

For Gradle commands (module-scoped tasks, `--tests` filtering, the root-`compileKotlin` ambiguity caveat) and the
rest of the build/test setup, see [DEVELOPMENT.md](DEVELOPMENT.md).
