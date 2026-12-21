# Wallet

A wallet receives credentials from issuers with OpenID4VCI, stores them in a `HolderAgent`, and presents them to
relying parties with OpenID4VP or the Digital Credentials API. Every flow comes in two flavours: clients from
`vck-openid-ktor` that send their requests with Ktor, and protocol clients from `vck-openid` that never send anything
and work with any HTTP stack (see [HTTP Stacks](ktor.md)).
{ .vck-lead }

!!! uv "On This Page"

    1. **Receive** it from an issuer with OpenID4VCI, bound to a key of the wallet:
       [Receive Credentials](#receive-credentials-with-openid4vci).
    2. **Validate and store** it in the `HolderAgent`, which checks issuer trust, status and required claims first:
       [Store the Credentials](#store-the-credentials).
    3. **Present** it to a relying party with OpenID4VP, after checking who asks and getting the user's consent:
       [Present Credentials](#present-credentials-with-openid4vp).
    4. **Or present it in the browser** through the Digital Credentials API:
       [The Digital Credentials API](#the-digital-credentials-api).

{% from 'annotations.jinja' import annotated %}

## Receive Credentials with OpenID4VCI

Three layers build on each other:

* `OpenId4VciClient` creates credential requests (proofs with its `ProofCreator`s, encryption) and decodes credential
  responses.
* `OpenId4VciProtocolClient` and `OAuth2ProtocolClient` add everything HTTP, i.e. DPoP, client attestation, nonces, and
  retries, but never send requests themselves: each call returns an `HttpExchange`.
* `OpenId4VciKtorClient` sends those exchanges with Ktor and runs the complete flows.

Issuance starts from a credential offer, which the wallet gets as a QR code or link from the issuer. Without an offer,
the wallet starts from the issuer's URL: load the metadata with `loadIssuerMetadata(issuerUrl, policy)`, let the user
pick a credential, and continue with `startProvisioningWithAuthRequestReturningResult`.

The client asks for signed issuer metadata first and validates them with the `issuerMetadataValidator`. The
credentials it returns are not stored yet: the `HolderAgent` validates them first, see
[Store the Credentials](#store-the-credentials).

=== "With Ktor"

    {% call annotated() %}
    ```kotlin
    --8<-- "docs/KtorClientExamples.kt:oid4vci-wallet-ktor"
    ```

    1. Your app's Ktor `HttpClient`, ideally with a persistent cookie storage. The client uses a copy that does not
       follow redirects. Its plugins must not re-send requests or react to error statuses, because DPoP proofs are
       single-use.
    2. Optional: attestation-based client authentication, e.g. with a Wallet Instance Attestation (WIA). Its key is also
       the DPoP key.
    3. The anchors of the providers of access certificates (WRPAC) and registration certificates (WRPRC).
    4. `LoadedIssuerMetadata.Signed` carries the report of rejected metadata; `Unsigned` metadata are not authenticated
       at all.
    5. In the authorization code flow, the user logs in at the issuer in the browser. Keep the context until the browser
       returns to the wallet app.
    6. After the browser redirects back to the wallet app, resume with the authorization code.
    {% endcall %}

=== "Any HTTP stack"

    Without the Ktor client, your code makes every call of the flow itself and sends the requests with its own HTTP
    client. This is the pre-authorized code flow; the KDoc of `OpenId4VciProtocolClient` lists the calls of the others.

    ```kotlin
    --8<-- "docs/OpenId4VciExamples.kt:oid4vci-wallet-protocol-client"
    ```

    1. `execute` sends the requests of an exchange with your HTTP client. [HTTP Stacks](ktor.md#without-ktor) shows it
       for OkHttp and Spring.
    2. For the authorization code flow, call `oauth2.startAuthorization` instead, open its URL in the browser, and
       request the token with `requestTokenWithAuthCode` after the browser redirects back.
    3. Every credential request needs a fresh nonce. If the issuer rejects it (`vci.isInvalidNonce`), repeat both
       calls once.
    4. Validated, but not stored yet; pass `renewalInfo` to be able to refresh the credential later.

### Store the Credentials

```kotlin
--8<-- "docs/KtorClientExamples.kt:oid4vci-wallet-store"
```

1. Rejected: show `prepared.validation.report`, e.g. of an untrusted issuer or missing required claims.
2. Store a rejected credential only after the user accepts it, and only as long as it is intact.

## Present Credentials with OpenID4VP

Use the two-step API when the user must review and choose credentials: prepare the response, show the user what is
requested and what matches, and finalize after consent.

=== "With Ktor"

    `OpenId4VpKtorHolder` fetches a request object passed by reference and posts the response. All other parameters are
    those of `OpenId4VpHolder`.

    {% call annotated() %}
    ```kotlin
    --8<-- "docs/KtorClientExamples.kt:oid4vp-wallet-ktor"
    ```

    1. Your app's Ktor `HttpClient`. The holder uses a copy that does not follow redirects. Its plugins must not re-send
       requests or react to error statuses: a re-sent response submits the presentation twice.
    2. There is no default policy: choose which checks have to pass.
    3. Show why, and what the relying party claims to be; continue only if the user decides to.
    4. Show `preparation.verifierInfo` and the matches to the user first, and continue after consent.
    5. The URL carrying the response, or the verifier's `redirect_uri` after posting it, which is always an absolute
       `https` URI.
    {% endcall %}

=== "Any HTTP stack"

    `OpenId4VpHolder` creates the response, and `OpenId4VpProtocolClient` returns the `HttpExchange`s to fetch the
    request object and to post the response.

    {% call annotated() %}
    ```kotlin
    --8<-- "docs/OpenId4VpHolderExamples.kt:oid4vp-wallet-protocol-client"
    ```

    1. There is no default policy: choose which checks have to pass.
    2. `execute` sends the requests of an exchange with your HTTP client, here to fetch a request object passed by
       reference. [HTTP Stacks](ktor.md#without-ktor) shows it for OkHttp and Spring.
    3. Show why, and what the relying party claims to be; continue only if the user decides to.
    4. Show `preparation.verifierInfo` and the matches to the user first, and continue after consent.
    5. Posts the response and returns the verifier's `redirect_uri`, if it sent one.
    {% endcall %}

### Trust in the Relying Party

To establish trust in the relying party sending a request, pass a `relyingPartyValidator` with
`RelyingPartyTrustAnchors`:

* WRPAC anchors, also for the client identifier prefixes `x509_san_dns` and `x509_hash`,
* WRPRC anchors,
* trusted attesters for `verifier_attestation`,
* a registry of known clients for `pre-registered`.

`startAuthorizationResponsePreparation(input, policy)` returns the report on the request next to the preparation state,
also for a rejected request, so that the wallet can show why. With `ValidationPolicy.registration` set to
`RegistrationPolicy.ValidateIfPresent`, relying parties without a WRPRC, e.g. mdoc readers outside the EUDI Wallet
ecosystem, are accepted through their access certificate alone.

## The Digital Credentials API

The browser's Digital Credentials API carries either OpenID4VP or ISO/IEC 18013-7 Annex C. `DcApiHolder` handles both.
It returns a `DcApiPreparationState` that keeps the selected protocol across matching, consent and finalization, and a
platform-independent `DigitalCredentialInterface` response.

The platform integration first converts the selected request into `RequestParametersFrom.DcApiRequest`. For serialized
`DigitalCredentialRequestOptions`, use `decodeDigitalCredentialRequestOptions()` followed by
`toRequestParametersFrom(...)`. Converting platform objects, such as an Android `Bundle`, stays in your app.

{% call annotated() %}
```kotlin
--8<-- "docs/DcApiExamples.kt:dcapi-wallet"
```

1. Supply the protocol and the trusted metadata that the platform's matcher returned.
2. Validates the relying party, e.g. its WRPAC and WRPRCs; see `validation.validationReport` and
   `validation.relyingParty`.
3. Render `preparation.presentationRequest` and the matches, then build the selected `CredentialPresentation` after
   consent.
4. Annex C only.
{% endcall %}

### ISO Use Cases

For an ISO request with use cases (ISO/IEC DIS 18013-5:2026, 10.2.5), the `IsoDeviceRetrievalMatchingResult` lists them
in `matchingResult.useCases`, with their purpose hints and which document sets the wallet can satisfy. The default
submission presents a satisfiable document set of each mandatory use case or, if every use case is optional, of the
first one the wallet can satisfy. To present an optional use case, or another document set, pass the document set
chosen for each use case to `matchingResult.toSubmission(selection)`.

ISO matches are keyed by `DocRequestId`, the position of a document request in the `DeviceRequest`, as DCQL matches are
keyed by credential query:

* `matchingResult.docRequestMatches` lists the matching credentials with the data elements to disclose,
* `matchingResult.deviceRequestMatchingResult` also the values of these data elements and, for each credential that
  does not match, why.

A submission maps each presented `DocRequestId` to its `DocRequestSubmissionOption`s, as `toSubmission` returns it, and
is passed to `IsoDeviceRetrieval.toCredentialPresentation(docRequestSubmissions)`.

### On iOS

`IosDcApiMdocPreRequestSummary` represents the system's pre-request disclosure summary without depending on Apple
frameworks, and converts for early matching with `toDeviceRequest()`. Once the full Annex C request arrives, require
`summary.isConsistentWith(request.parameters.isoMdocRequest)` before continuing, so that the final request cannot ask
for other data than the system showed. The iOS response encoder accepts Annex C responses only; OpenID4VP responses
take a different platform return path.

## Holder Keys

Every credential is bound to a key of the wallet, which signs the proof of possession during issuance and the key
binding JWT or device authentication of each presentation. A wallet may use a different key for every credential: the
`HolderKeyResolver` of the `HolderAgent` finds the key from an SD-JWT VC's `cnf`, an mdoc's `deviceKey`, or a VC-JWT's
`did:key` in `sub`. A wallet with a single key uses `HolderKeyResolver.single(keyMaterial)`.

On iOS, `KeyMaterialAdapter.fromSecKey` signs with a key held in the Keychain or the Secure Enclave; see
[iOS and the Swift Package](ios.md).
