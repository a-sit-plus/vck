# Migrating from VC-K 9.0 to 10.0

VC-K 10.0 replaces the last JSONPath-based APIs with typed requests and claim references, follows the extended device
requests of ISO/IEC DIS 18013-5:2026, binds every credential to its own holder key, and tightens a long list of checks
to what OpenID4VP 1.0, OpenID4VCI 1.0 and RFC 9901 require. Most applications need three changes: request credentials
with `RequestedCredential`, construct holders with a `HolderKeyResolver`, and pass the wallet's `client_id` to the
`JwtProofCreator`. Then go through [Changes the Compiler Will Not Tell You](#changes-the-compiler-will-not-tell-you):
several of them change which credentials match or which responses are accepted.

The [changelog](CHANGELOG.md) lists every change of 10.0.0. This guide covers the ones you will run into.

## Reading This Page

Every renamed or removed API is listed by its old name, with its replacement and whether the old code still compiles.
You can work through the tables by hand or hand them to a coding assistant; neither needs an IDE quick fix.

Where code changes, a pair of tabs shows the same task twice: **VC-K 9.0** first, then **VC-K 10.0**. Names such as
`holderKeyMaterial` or `walletClientId` stand for your own values. The examples use the test scheme
`ConstantIndex.AtomicAttribute2023`; your own credential schemes work the same way.

In the tables, **Breaks** means that the old code no longer compiles. **Deprecated** means that it still compiles, with
a warning that names the replacement. **Compiles** means that it compiles unchanged, but behaves differently.

We suggest this order: dependencies, requesting credentials, holders and their keys, issuance, the ISO mdoc and DCQL
types you use directly, and finally the silent changes.

## Changes the Compiler Will Not Tell You

!!! danger "Check these even if everything compiles"
    Each of them changes which credentials match, which requests are accepted, or whether issuance succeeds.

* **VC-JWT claims are named from the root of the VC.** DCQL claims paths for `jwt_vc_json` start at the VC, e.g.
  `["credentialSubject", "given_name"]` instead of `["given_name"]` (OpenID4VP 1.0, B.1.2). A VC-K 9.x verifier's query
  with claims no longer matches a 10.0 wallet's VC-JWTs, and vice versa; queries without claims are not affected.
  `CredentialToJsonConverter.toJsonElement` returns the VC itself. The issuer advertises the claims of a `jwt_vc_json`
  credential configuration the same way. See [VC-JWT Claim Paths](#vc-jwt-claim-paths).
* **Optional attribute paths are optional.** In 9.0, `optionalAttributePaths` of a `RequestOptionsCredential` were
  requested as required claims. Now they are claims requested if available, as `claim_sets` `[required + optional]` and
  `[required]`. They are one bundle: if the holder's credential lacks one of them, none of them is presented.
* **A VC-JWT is holder-bound only through a `did:key` in `sub`.** Stored VC-JWTs with another `sub`, e.g. a JWK
  thumbprint, no longer match holder-bound queries and fail validation as holder-bound credentials.
* **A key attestation has to attest exactly the proof key of its request.** 9.0 only required the first of its
  `attested_keys` to be the signing key; a loader that attests several keys now fails.
* **Proofs use only an algorithm the issuer lists.** Proofs and key attestations use an algorithm of
  `proof_signing_alg_values_supported` (OpenID4VCI 1.0, F.1, F.3), also those of your own `ProofCreator`s; creation fails
  if the issuer lists none. Issuance fails if the issuer lists `cryptographic_binding_methods_supported` but no proof can
  be created, also without `proof_types_supported`.
* **Received credentials have to be bound to their request's proof keys.** From issuers that require no binding, only
  credentials without a holder key can be stored. A holder with a `HolderKeyResolver` fails preparing a credential, and
  with it its batch, if the proof key of its request is unknown, e.g. with an `AttestationProofCreator` without a key
  supplier or a `ProofCreator` that implements only `invoke`.
* **`RequestParser` no longer fetches request objects by reference.** `parseRequestParameters` fails with
  `InvalidRequest` for a request that carries its request object only in `request_uri`. Fetch it with
  `OpenId4VpProtocolClient.prepareAuthorizationResponse`, or use `OpenId4VpKtorHolder`.
* **Only `DcApiHolder` restricts matches to the credentials the platform selected.** `OpenId4VpHolder` and
  `Iso180137AnnexCHolder` match all stored credentials, also for a DC API request.
* **Presentations always carry a submission.** The holder no longer derives a default submission while it creates the
  response: build one with `CredentialMatchingResult.toDefaultCredentialPresentation()`. A request without matching
  credentials is answered with `access_denied`, one without a DCQL query with `invalid_request`.
* **Wallets reject transaction data naming a DCQL query without holder binding**, and `OpenId4VpRequestOptions` refuses
  to create such requests (OpenID4VP 1.0, B.3.3).
* **`trusted_authorities` of type `aki` match differently.** They now match VC-JWTs (by the `x5c` the validation vouches
  for) and mdocs with the `x5chain` in the protected header, and in the verifier only certificates of
  `ValidatedCredential.issuerChain`, no longer any certificate someone added to an unsigned `x5chain`.
* **mdoc request classes reject what the CDDL does not allow**, also when decoding, e.g. a `DeviceRequest` without
  `docRequests` or an `ItemsRequest` without name spaces. `DocRequestInfo.docResponseEncryption` is encoded as a tag-24
  byte string instead of a map, which changes its wire format.
* **`RelyingPartyValidator` fails `requestData` of a device request with a `deviceRequestInfo`** that only the
  `readerAuth` of its document requests authenticates, e.g. one with use cases but without `readerAuthAll`.
* **`DcApiVerifier.createAuthnRequest` fails for `transactionData` offered over ISO/IEC 18013-7 Annex C**, before it
  creates any request, instead of sending the Annex C request without it.
* **SD-JWT salts are strings.** A disclosure whose salt is not base64url is accepted now, and one whose salt or claim name
  is not a JSON string is rejected. `SelectiveDisclosureItem.salt` changes type, see [SD-JWT](#sd-jwt).
* **Default submissions are ordered by validity and age.** The `orderingValidator` of `HolderAgent` is ignored.

## Dependencies

Update every VC-K artefact to 10.0.0. The JVM target is now Java 21, because `vck-longfellow`'s Multipaz builds for it;
Android targets stay on Java 17.

| Change | Old code |
| --- | --- |
| No module depends on `at.asitplus:jsonpath4k` and its transitive `antlr-kotlin-runtime`, not even `csc-data-classes` or `sd-jwt-type-metadata`, and no XCFramework exports them. | **Breaks** if you used them through VC-K: declare them yourself. |
| The Swift package moved from `a-sit-plus/vck-ios` into this repository as the product `VckIos`. | **Breaks** for Swift code, see [iOS](#ios). |

## Requesting Credentials

`RequestOptionsCredential` named claims with JSONPath-like attribute paths, and its optional paths were in fact required.
`RequestedCredential` names the representation in its type, takes `JsonClaimReference`s or `MdocClaimReference`s, and
says with a `ClaimSelection` which claims are required, requested if available, or alternatives.

=== "VC-K 9.0"

    ```kotlin
    --8<-- "LegacyExamples.kt:legacy-request-sd-jwt"
    ```

=== "VC-K 10.0"

    ```kotlin
    --8<-- "docs/migration/MigrationExamples.kt:migration-request-sd-jwt"
    ```

The 9.0 request requires all three claims. The 10.0 request requires the name and asks for the date of birth only if the
credential has it, as the `claim_sets` `[all three]` and `[the two required ones]`.

| VC-K 9.0 | VC-K 10.0 | Old code |
| --- | --- | --- |
| `RequestOptionsCredential(scheme, representation, attributePaths, optionalAttributePaths)` | `RequestedCredential.SdJwt`, `.VcJwt` or `.Mdoc` with `ClaimSelection.All(required, ifAvailable)`; `RequestOptionsCredential.toRequestedCredential()` converts as a first step | **Deprecated** |
| `RequestedAttributePaths` | `Set<JsonClaimReference>` or `Set<MdocClaimReference>` | **Deprecated** |
| `RequestedAttributes` | – | **Breaks** (removed, unused) |
| `CredentialPresentationRequestBuilder(credentials = setOf(...))` | `CredentialPresentationRequestBuilder(vararg RequestedCredential)` or `(Collection<RequestedCredential>)`, holding a `RequestedPresentation` | **Breaks**: the named `credentials` now takes `RequestedCredential`s |
| `CredentialPresentationRequestBuilder(vararg RequestOptionsCredential)` | as above | **Deprecated** |
| `CredentialPresentationRequestBuilder.fromRequestOptions(collection)` | as above | **Deprecated** |
| `CredentialPresentationRequestBuilder.toDCQLRequest(): DCQLRequest?` | returns a non-null `DCQLRequest` | **Compiles**, with a warning on the now unnecessary `?.` or `!!` |
| `CredentialPresentationRequestBuilder` as a `data class` (`copy`, `equals`, `componentN`) | a plain class | **Breaks** where you used them |
| `optionalAttributePaths`, requested as required claims | requested if available, as one bundle | **Compiles** |
| A scheme without the type identifier of the requested representation drops its credential query | fails building the request | **Compiles** |
| `toIsoDeviceRetrievalRequest()` for credentials other than mdocs | fails | **Compiles** |
| `JsonClaimReference(normalizedJsonPath: NormalizedJsonPath)` | `JsonClaimReference(name, vararg names)` or `JsonClaimReference(DCQLClaimsPathPointer(...))` | **Breaks** |
| `JsonClaimReference` as a `@JvmInline value class` | a `data class`; its JSON form is unchanged | **Compiles** in Kotlin; Java callers can now call its constructors |
| `MdocClaimReference(namespace, element)` only | also `MdocClaimReference(scheme, claimName)` in the scheme's `isoNamespace` | **Compiles** |

### VC-JWT Claim Paths

DCQL claims paths of a VC-JWT now start at the root of the VC, as OpenID4VP 1.0, B.1.2 requires, so that VC-K wallets and
verifiers interoperate with others. `RequestOptionsCredential.toRequestedCredential()` prefixes `credentialSubject` to
attribute paths that do not start with it; with `RequestedCredential.VcJwt`, name it yourself.

=== "VC-K 9.0"

    ```kotlin
    --8<-- "LegacyExamples.kt:legacy-request-vc-jwt"
    ```

=== "VC-K 10.0"

    ```kotlin
    --8<-- "docs/migration/MigrationExamples.kt:migration-request-vc-jwt"
    ```

The required claims of a VC-JWT credential scheme (`CredentialScheme.requiredClaims`) are qualified with
`credentialSubject` too, unless the new `VcJwtCredentialScheme.vcJwtClaimPathsAreQualified` is `true`, as for schemes
derived from type metadata. A VC-JWT is presented as a whole also if the query requests some of its claims, since none of
them is selectively disclosable; `DCQLCredentialQuery.match` then reports an `AllClaimsMatchingResult`.

### ISO mdoc Requests

A data element of an mdoc is requested with an `MdocClaimReference`, which names its name space, instead of a claims
path pointer. `RequestedCredential.Mdoc` takes an `IsoMdocCredentialScheme`: a scheme you resolved with
`AttributeIndex.resolveIdentifier` has to be cast to it first.

=== "VC-K 9.0"

    ```kotlin
    --8<-- "LegacyExamples.kt:legacy-request-mdoc"
    ```

=== "VC-K 10.0"

    ```kotlin
    --8<-- "docs/migration/MigrationExamples.kt:migration-request-mdoc"
    ```

| VC-K 9.0 | VC-K 10.0 | Old code |
| --- | --- | --- |
| `IsoPresentationParameters.claims` and `IsoMdocZkBackend.generate(requestedClaims)` as `NormalizedJsonPath`s | `MdocClaimReference`s | **Breaks** |
| `NormalizedJsonPath.toIsoNamespaceAttribute()` | – (a requested claim is always a name space and a data element identifier) | **Breaks** |
| `DCQLClaimsPathPointer.toIsoMdocClaimPath(scheme)`, `DCQLClaimsPathPointer.toSingleItemsRequest()` | `MdocClaimReference` | **Breaks** |
| `RequestOptionsCredential` (`ISO_MDOC`) with a pointer of three names or an index | fails construction | **Compiles**, fails at run time |
| `RequestOptionsCredential.toDocRequest()` for another representation, or ignoring pointers of three or more names | fails | **Compiles** |
| `RequestOptionsCredential.toDocRequest()` only for an `IsoMdocCredentialScheme` | any scheme with an `isoDocType` | **Compiles** |
| `CredentialPresentationRequestBuilder` putting a data element into the name space `mdoc` for a scheme without `isoNamespace` | no longer | **Compiles** |
| Typed requests to an ISO `DeviceRequest` | `RequestedPresentation.toDeviceRequest()`, `RequestedCredential.Mdoc.toDocRequest()` with alternative data elements and use cases | new |

## Holders and Their Keys

A holder may now use a different key for every credential: `HolderKeyResolver` finds the key a credential is bound to,
from an SD-JWT VC's `cnf`, an mdoc's `deviceKey`, or a VC-JWT's `did:key` in `sub`. A holder with one key uses
`HolderKeyResolver.single`.

Storing a credential changes with it. `storeCredential` took the credential as issued. `storeCredentialBoundTo`
validates it first, against a policy you choose and the keys it has to be bound to, and returns the report next to
the stored entry.

=== "VC-K 9.0"

    ```kotlin
    --8<-- "LegacyExamples.kt:legacy-store-credential"
    ```

=== "VC-K 10.0"

    ```kotlin
    --8<-- "docs/migration/MigrationExamples.kt:migration-store-credential"
    ```

    1. What 9.0 checked for a holder without trust anchors: signatures, but neither trust nor status. Use
       `TrustPolicy.RequireAuthorizedSigner` once the holder's `CredentialValidator` has anchors.
    2. The keys of the proofs you sent in the credential request. A credential bound to another key is rejected.
    3. `storedEntry` is `null` for a rejected credential, and the report says why. To store it after the user accepts
       it, see [Store the Credentials](guides/wallet.md#store-the-credentials).

| VC-K 9.0 | VC-K 10.0 | Old code |
| --- | --- | --- |
| `HolderAgent(keyMaterial, ...)` | `HolderAgent(holderKeyResolver = HolderKeyResolver.single(keyMaterial), ...)`; pass the resolver by name | **Deprecated** |
| `HolderAgent(..., orderingValidator = ...)` | – (ordering relies on validity and age) | **Deprecated**, and the value is ignored |
| `Holder.keyMaterial` | `Holder.holderKeyResolver` | **Deprecated**; fails for a holder with a `HolderKeyResolver` |
| `VerifiablePresentationFactory(keyMaterial)` | `VerifiablePresentationFactory(holderKeyResolver = ...)` | **Deprecated** |
| `DcApiHolder`, `Iso180137AnnexCHolder`, `OpenId4VpKtorHolder` constructors taking `keyMaterial` | pass the holder | **Deprecated** |
| `HolderAgent.storeCredentialWithReport`, `prepareCredentialStorage`, `Holder.storeCredential` | `HolderAgent.storeCredentialBoundTo`, `prepareCredentialStorageBoundTo` with the expected holder keys | **Deprecated**; fail for a holder with a `HolderKeyResolver` |
| `CredentialValidationContext.expectedHolderKey` | `expectedHolderKeys` | **Deprecated**, but without a warning where it is passed to the constructor or `copy` |
| `HolderBindingPolicy` with its 9.0 cases | also `HolderBindingPolicy.RequireNoKey` | **Breaks** exhaustive `when` expressions |
| A VC-JWT holder-bound by any `sub` | only by a `did:key` in `sub` | **Compiles** |
| `SubjectCredentialStore.StoreEntry.getDcApiId()` | `calcDcApiId()` of `vck-openid` | **Deprecated** |

## Presenting Credentials

### Submissions

| VC-K 9.0 | VC-K 10.0 | Old code |
| --- | --- | --- |
| `CredentialPresentation.DCQLPresentation.credentialQuerySubmissions` and `IsoDeviceRetrievalPresentation.submissions`, nullable | non-null; build a default with `CredentialMatchingResult.toDefaultCredentialPresentation()` | **Breaks** where you pass `null` |
| `CredentialPresentationRequest.toCredentialPresentation()` without submissions | `CredentialMatchingResult.toDefaultCredentialPresentation()` | **Deprecated** at level `ERROR`, which does not compile |
| `HolderDCQLQueryMatchingResult(...)` | takes the matched `dcqlQuery`, which `HolderAgent` sets | **Breaks** where you construct it |
| `HolderDCQLQueryMatchingResult.toDefaultSubmission(dcqlQuery)` | `toDefaultSubmission()`, or `toSubmission(selection)` for the End-User's choice of `credentialSets` | **Deprecated** |
| `Holder.matchPresentationRequestAgainstCredentialStore(..., filterByIds)` with a default | the overload without `filterByIds`, which implementations of `Holder` have to implement; then `filterCredentials(predicate)` | **Deprecated**, and **Breaks** implementations of `Holder` |
| `HolderAgent.matchDeviceRetrievalAgainstCredentialStore(..., filterByIds)` | without `filterByIds`, then `filterCredentials(predicate)` | **Breaks** |
| `OpenId4VpHolder.getMatchingCredentials` restricting a DC API request to `credentialIds` | only `DcApiHolder.getMatchingCredentials` does | **Compiles** |

### DCQL

| VC-K 9.0 | VC-K 10.0 | Old code |
| --- | --- | --- |
| `DCQLClaimsPathPointer.query` returning a JSONPath `NodeList` | a `List<DCQLSelectedClaim>`, each with its `value` and concrete `path` | **Breaks** |
| `DCQLClaimsQueryResult.JsonResult.nodeList` | `selectedClaims` | **Breaks** |
| `DCQLClaimsPathPointerSegment.query` | – (processing needs the whole selection) | **Breaks** |
| `ValidatedCredential.VcJwt` holding only the payload | holds the VC-JWT as received, `signed`; `credential` still returns the payload | **Breaks** where you construct it |
| A credential satisfying no claim combination: `NoSuchElementException` | `IllegalArgumentException` naming the credential query | **Compiles** |
| Identifiers with any Unicode letter or digit | ASCII letters, digits, `_` and `-` only | **Compiles** |
| Only the first claims query of each claim has to match | every claims query of a combination | **Compiles** |
| `DCQLQuery.toIso180137AnnexCDeviceRequest()` requesting more or other than the query | fails for what a `DeviceRequest` can not express | **Compiles** |

### ISO Device Retrieval

ISO matching and submission follow DCQL: document requests are identified by `DocRequestId`, their position in
`docRequests`, and the rules live in `openid-data-classes`.

| VC-K 9.0 | VC-K 10.0 | Old code |
| --- | --- | --- |
| `IsoDeviceRetrievalQueryMatchingResult.documentMatches` | `DeviceRequestMatchingResult.docRequestMatchingResults`, or `docRequestMatches` for the matches only | **Breaks** |
| `IsoDeviceRetrievalCredentialMatch(credentialIndex, requestedClaims)` | a `Pair<UInt, DocRequestMatch>` in `DeviceRequestMatchingResult.docRequestMatches` | **Breaks** |
| `IsoDeviceRetrievalClaimMatch(namespace, claimName, claimValue)` | an `ElementReference` and its `IssuerSignedItem` in `DocRequestMatch.disclosedItems` | **Breaks** |
| `HolderIsoDeviceRetrievalQueryMatchingResult.queryMatchingResult`, `documentMatches` | `deviceRequestMatchingResult`, `docRequestMatches`; the constructor takes `(deviceRequestMatchingResult, credentials, deviceRequest)` | **Breaks** |
| `HolderIsoDeviceRetrievalQueryMatchingResult.toDefaultSubmission()` | returns a `Map<DocRequestId, List<DocRequestSubmissionOption<Credential>>>`, and follows use cases; `toSubmission(selection)` for the End-User's choice | **Breaks** |
| `DeviceRequestCredentialDisclosure(docRequestIndex, credential, disclosedAttributes)` | `DocRequestSubmissionOption(credential, disclosedElements)` under `DocRequestId(docRequestIndex)` in a map | **Breaks** |
| `CredentialPresentation.IsoDeviceRetrievalPresentation.submissions` | `docRequestSubmissions` | **Breaks** |
| `IsoDeviceRetrieval.toCredentialPresentation(submissions)` | `toCredentialPresentation(docRequestSubmissions)`, without a default | **Breaks** |
| `MdocClaimReference.ArraySerializer` | `ElementReference.ArraySerializer` | **Breaks** |
| `AuthenticatedReader` | gains `deviceRequestInfoAuthenticated` | **Breaks** where you construct it |
| `DocRequestInfo.docResponseEncryption` as a map | `ByteStringWrapper<EncryptionParameters>`, a tag-24 byte string | **Breaks** |
| mdoc request classes accepting invalid CDDL | rejected on construction and decoding | **Compiles** |

### Verifiers and the DC API

Requests over the Digital Credentials API have their own options, `DcApiRequestOptions`, which no longer carry the
parameters that only make sense for redirects. A DCQL request you already build goes into
`DcApiPresentationRequest.Raw`; pass a `RequestedPresentation` instead to offer it over ISO/IEC 18013-7 Annex C too.

=== "VC-K 9.0"

    ```kotlin
    --8<-- "LegacyExamples.kt:legacy-dcapi-request"
    ```

=== "VC-K 10.0"

    ```kotlin
    --8<-- "docs/migration/MigrationExamples.kt:migration-dcapi-request"
    ```

| VC-K 9.0 | VC-K 10.0 | Old code |
| --- | --- | --- |
| `DcApiVerifier.createAuthnRequest(OpenId4VpRequestOptions, ...)` | `createAuthnRequest(DcApiRequestOptions, ...)`; `DcApiRequestOptions.from` converts | **Deprecated** |
| `OpenId4VpRequestOptions.euWrprc`, `verifierInfo` | `OpenId4VpRequestOptions.registrationCertificate` (`RelyingPartyRegistrationCertificate` with JWT and CWT) | **Deprecated** |
| `ClientIdScheme.issuerUri`, `ClientIdScheme.PreRegistered(clientId, redirectUri, issuerUri)` | `iss` is always the client identifier | **Deprecated**; `issuerUri` is always `null` |
| `DcApiVerifier.createAuthnRequest` with `transactionData` over Annex C | fails | **Compiles** |
| `verifier_info` with empty or dangling `credential_ids` | rejected | **Compiles** |

## Issuing Credentials

The wallet's `client_id` belongs to the proof JWT, so it moves from `OpenId4VciClient` to `JwtProofCreator`, and
`OpenId4VciProtocolClient` takes the OAuth 2.0 client first.

=== "VC-K 9.0"

    ```kotlin
    --8<-- "LegacyExamples.kt:legacy-vci-client"
    ```

=== "VC-K 10.0"

    ```kotlin
    --8<-- "docs/migration/MigrationExamples.kt:migration-vci-client"
    ```

| VC-K 9.0 | VC-K 10.0 | Old code |
| --- | --- | --- |
| `OpenId4VciClient(clientId = ..., ...)` | `OpenId4VciClient(proofCreators = ...)`; the `client_id` goes to `JwtProofCreator` | **Deprecated** |
| `JwtProofCreator(keyMaterial)` | `JwtProofCreator(keyMaterial, clientId)` | **Breaks** |
| `OpenId4VciClient` methods taking `clientId` | the overloads without it | **Deprecated** |
| `OpenId4VciClient.selectSupportedCredentialFormat` | in the companion object | **Deprecated** |
| `OpenId4VciProtocolClient(vciClient, oauth2Client, issuerMetadataValidator)` | `OpenId4VciProtocolClient(oauth2ProtocolClient, openId4VciClient, issuerMetadataValidator)` | **Deprecated** if you pass all three; **Breaks** otherwise, as the deprecated constructor has no defaults |
| `OpenId4VciProtocolClient.vciClient`, `oauth2Client` | private | **Deprecated** |
| `RemoteResourceRetrieverFunction`, `RemoteResourceRetrieverInput`, e.g. in `OpenId4VciClient` and `RequestParser` | – (the protocol clients return `HttpExchange`s) | **Breaks** |
| A `ProofCreator` implementing `invoke` | also `createProof`, returning a `CreatedProof` with the keys it proves; its default proves no known key | **Compiles**, but a holder with a `HolderKeyResolver` fails preparing the credential: implement `createProof` |
| `KeyAttestationInput`, `ReceivedCredential.Decoded`, `OpenId4VciClient.CredentialRequest.Plain` / `.Encrypted` | new fields (`keys`, ...) | **Breaks** `copy` and `componentN` |

### Credential Issuers and Authorization Servers

| VC-K 9.0 | VC-K 10.0 | Old code |
| --- | --- | --- |
| `SimpleAuthorizationService(supportedSigningAlgorithms = ...)` | – | **Breaks** |
| `KeyAttestationChecks(...)` | gains `keyStorage` | **Breaks** `copy` and `componentN` |
| `TokenService.tokenExchange`, `OAuth2ProtocolClient.requestTokenWithTokenExchange`, `OAuth2KtorClient.requestTokenWithTokenExchange`, `OAuth2Client.AuthorizationForToken.TokenExchange` | – (Token Exchange is not supported) | **Deprecated** |
| User info endpoints in `OAuth2ProtocolClient`, `OAuth2KtorClient`, `HttpExchange` | token introspection; `RemoteOAuth2AuthorizationServerAdapter(loadOidcUserInfo = ...)` | **Breaks** |
| `jwt_vc_json` claims advertised as `["given_name"]` | as `["credentialSubject", "given_name"]` | **Compiles** |
| Requests with more than one proof type | rejected with `invalid_credential_request` | **Compiles** |
| Unknown grant types answered with `invalid_request` | `unsupported_grant_type` | **Compiles** |

## Validation

### Reading the Verifier's Result

`vpTokenResult` and the `Verifier.VerifyPresentationResult` classes behind it are gone. A processed response carries
one `PresentationValidationResult` per presentation, by the credential query it answers. Its `presentation` is the
validated presentation, with the credential as `CredentialValidator` returns it everywhere else.

=== "VC-K 9.0"

    ```kotlin
    --8<-- "LegacyExamples.kt:legacy-verifier-result"
    ```

    1. Fails for a response that the verifier's policy rejects.

=== "VC-K 10.0"

    ```kotlin
    --8<-- "docs/migration/MigrationExamples.kt:migration-verifier-result"
    ```

    1. `presentation` is `null` for a rejected presentation, and `rejection()` returns the cause. The report of the
       whole response is `result.validationReport`.

A rejected presentation no longer makes anything throw: check `result.validationReport.decision`, or each
`presentation`, before you use the claims.

### Timeliness

The timeliness validators of credentials are replaced by one `ValidityPeriod`: read the `validityPeriod` of a
`VerifiableCredentialJws`, `VerifiableCredentialSdJwt` or `MobileSecurityObject`, and check it with
`ValidityPeriod.check(timeScope, artifact)`.

| VC-K 9.0 | VC-K 10.0 | Old code |
| --- | --- | --- |
| `VcJwsTimelinessValidator`, `SdJwtTimelinessValidator`, `MdocTimelinessValidator`, `MobileSecurityObjectTimelinessValidator` | `ValidityPeriod.check(timeScope, artifact)` | **Breaks** |
| `VcJwsTimelinessValidationDetails`, `SdJwtTimelinessValidationDetails`, `MdocTimelinessValidationDetails`, `MobileSecurityObjectTimelinessValidationSummary`, `CredentialTimelinessValidationSummary`, `TimelinessIndicator` | `ValidityPeriod` | **Breaks** |
| `EntityExpiredError`, `EntityNotYetValidError` | `TimelinessException` with the whole validity period | **Breaks** |
| `TimelinessValidation.details` | `validity` | **Breaks** |
| `Verifier` and the legacy validation classes deprecated in 9.0 | `CredentialValidator`, `RelyingPartyValidator` | **Breaks** (removed) |
| Certificate validity in trust checks without leeway | tolerates the policy's `timeLeeway`; `X509Certificate.isTrustedBy`, `isValidAt`, `isExpired`, `isNotYetValid` take `leeway` | **Compiles** |

### SD-JWT

| VC-K 9.0 | VC-K 10.0 | Old code |
| --- | --- | --- |
| `ValidatedCredential.SdJwtVc(credential, sdJwtSigned, reconstructedJsonObject, disclosures)` | `ValidatedCredential.SdJwtVc(credential, decoded: SdJwtDecoded)` | **Breaks** where you construct it |
| `ValidatedCredential.SdJwtVc.sdJwtSigned`, `reconstructedJsonObject`, `disclosures` | `decoded.sdJwtSigned`, `decoded.reconstructedJsonObject`, `decoded.validDisclosures` | **Deprecated** |
| `SelectiveDisclosureItem.salt: ByteArray` | `String`, exactly as in the disclosure; the constructor taking a `ByteArray` base64url-encodes it | **Breaks** |
| `SdJwtDecoded.reconstructedJsonObject`, nullable | non-null, processed as RFC 9901, 7.1 step 3 | **Compiles**, with a warning on the now unnecessary `?.` |
| `SdJwtTypeMetadataClaimInformationPath.process` | – | **Breaks** |

### Trust Lists

| VC-K 9.0 | VC-K 10.0 | Old code |
| --- | --- | --- |
| `LoteProfile.statusDeterminationApproach`, `schemeCommunityRules`, `schemeCountryCode` | not validated | **Deprecated** |
| An unverified List of Trusted Entities | `VerifyLoTE` before `LoTEFilterService` or `LoTETrustAnchorProvider` | new |

## iOS

The Swift package moved from `a-sit-plus/vck-ios` into this repository: add `https://github.com/a-sit-plus/vck` and the
product `VckIos`. The Kotlin package is now `at.asitplus.wallet.ios`; Swift names are unchanged. See
[iOS and the Swift Package](guides/ios.md).

| `a-sit-plus/vck-ios` | VC-K 10.0 | Old code |
| --- | --- | --- |
| `VckSerializer` | `JoseCodec`, `CoseCodec`, and `JwsCompactCodec` for compact JWS | **Breaks** |
| `remoteResourceRetriever` of `OpenId4VpHolderBuilder`, `OpenId4VciClientAdapter`, `OpenId4VciClientDefaults` | – | **Breaks** |
| `OpenId4VciClientAdapter(keyMaterial:loadKeyAttestation:...)`, `WalletServiceAdapter`, `WalletServiceDefaults` | `proofCreators: [JwtProofCreator(...), AttestationProofCreator(...)]`, `service` | **Breaks** |
| `SubjectCredentialStoreAdapter` with more methods | only `getCredentials` and `storeCredential(entry:)` | **Breaks** |
| `OpenId4VciClientAdapter.clientId` | `JwtProofCreator(keyMaterial:clientId:...)` and `protocolClient(clientId:...)`; `OpenId4VciProtocolClient.create(vciClient:oauth2Client:...)` with an OAuth 2.0 client | **Breaks** |
| `OpenId4VciClientDefaults.keyMaterial`, `OpenId4VciProtocolClientDefaults.dpopKeyMaterial` | `KotlinDefaults.ephemeralKey` | **Breaks** |
| `BasicWallet`, `BasicWalletFactory`, `WalletProviderClient` | – (demo code, not part of VC-K) | **Breaks** |

??? info "For LLMs and agents: how this page is built, and the mapping in one list"
    The code on this page is cut from tests. The VC-K 9.0 side compiles against the released 9.0.0 in
    `docs/migration-legacy` (`./gradlew migrationLegacyExamples`), the VC-K 10.0 side against the current sources in
    `vck-openid/src/commonTest/kotlin/examples/docs/migration`. In the Markdown source, a code block holds only a line
    that starts with `--8<--`, followed by a quoted `file:region`.

    * The file lives in one of the directories listed under `pymdownx.snippets` → `base_path` in `docs/zensical.toml`,
      relative to `docs/`.
    * The region is the code between `// --8<-- [start:region]` and `// --8<-- [end:region]`.
    * A line `=== "label"` starts a tab; the block indented below it belongs to that tab. The first tab is always 9.0.
    * The **Old code** column says **Breaks** (does not compile), **Deprecated** (compiles with a warning naming the replacement)
      or **Compiles** (compiles unchanged, behaves differently). Check every **Compiles** row and every item of
      [Changes the Compiler Will Not Tell You](#changes-the-compiler-will-not-tell-you) against the code: a successful
      build does not prove them.

    Old name → new name, by area:

    * Requests: `RequestOptionsCredential` → `RequestedCredential.SdJwt` / `.VcJwt` / `.Mdoc` with
      `ClaimSelection.All(required, ifAvailable)`; `attributePaths` → `required`; `optionalAttributePaths` →
      `ifAvailable`; `DCQLClaimsPathPointer("x")` → `JsonClaimReference("x")`; VC-JWT `["x"]` →
      `JsonClaimReference("credentialSubject", "x")`; mdoc paths → `MdocClaimReference(namespace, element)` or
      `MdocClaimReference(scheme, element)`; `CredentialPresentationRequestBuilder(credentials = setOf(...))` →
      `CredentialPresentationRequestBuilder(requestedCredential, ...)`; `NormalizedJsonPath` → `JsonClaimReference` /
      `MdocClaimReference`.
    * Holders: `HolderAgent(keyMaterial)` → `HolderAgent(holderKeyResolver = HolderKeyResolver.single(keyMaterial))`;
      `Holder.keyMaterial` → `Holder.holderKeyResolver`; `storeCredential` / `storeCredentialWithReport` /
      `prepareCredentialStorage` → `storeCredentialBoundTo` / `prepareCredentialStorageBoundTo`;
      `expectedHolderKey` → `expectedHolderKeys`; `getDcApiId()` → `calcDcApiId()`; drop `orderingValidator`.
    * Presentations: `toCredentialPresentation()` → `CredentialMatchingResult.toDefaultCredentialPresentation()`;
      `toDefaultSubmission(dcqlQuery)` → `toDefaultSubmission()`; `submissions` → `docRequestSubmissions`;
      `DeviceRequestCredentialDisclosure` → `DocRequestSubmissionOption` under `DocRequestId`;
      `IsoDeviceRetrievalQueryMatchingResult` → `DeviceRequestMatchingResult`; `documentMatches` →
      `docRequestMatches`; `queryMatchingResult` → `deviceRequestMatchingResult`; `IsoDeviceRetrievalClaimMatch` →
      `ElementReference` + `IssuerSignedItem`; `MdocClaimReference.ArraySerializer` → `ElementReference.ArraySerializer`;
      `nodeList` → `selectedClaims`.
    * Verifiers: `euWrprc` / `verifierInfo` → `registrationCertificate`;
      `DcApiVerifier.createAuthnRequest(OpenId4VpRequestOptions, ...)` → `createAuthnRequest(DcApiRequestOptions, ...)`.
    * Issuance: `OpenId4VciClient(clientId, ...)` → `OpenId4VciClient(proofCreators)`; `JwtProofCreator(keyMaterial)` →
      `JwtProofCreator(keyMaterial, clientId)`; `OpenId4VciProtocolClient(vciClient, oauth2Client)` →
      `OpenId4VciProtocolClient(oauth2ProtocolClient, openId4VciClient)`; `RemoteResourceRetrieverFunction` →
      the `HttpExchange`s of the protocol clients.
    * Validation: `*TimelinessValidator`, `*TimelinessValidationDetails`, `TimelinessIndicator`, `EntityExpiredError`,
      `EntityNotYetValidError` → `ValidityPeriod` and `TimelinessException`; `TimelinessValidation.details` →
      `validity`; `ValidatedCredential.SdJwtVc.sdJwtSigned` / `reconstructedJsonObject` / `disclosures` →
      `decoded.sdJwtSigned` / `decoded.reconstructedJsonObject` / `decoded.validDisclosures`.
    * iOS: `VckSerializer` → `JoseCodec` / `CoseCodec` / `JwsCompactCodec`; `OpenId4VciClientDefaults.keyMaterial`,
      `OpenId4VciProtocolClientDefaults.dpopKeyMaterial` → `KotlinDefaults.ephemeralKey`.
