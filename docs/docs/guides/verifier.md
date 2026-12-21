# Verifier

A verifier (relying party) asks a wallet for credentials and checks what comes back. VC-K offers two entry points:
`OpenId4VpVerifier` for OpenID4VP over QR codes, deep links and redirects, and `DcApiVerifier` for the browser's
[Digital Credentials API]({{ config.extra.links.dc_api }}). Both are in `vck-openid`, and both validate every
presentation with the same `CredentialValidator`, described in [Credential Validation](validation.md).
{ .vck-lead }

## OpenID4VP

The verifier creates an authorization request, hands its URL to the wallet as a QR code or deep link, and then
validates the URL or POST body the wallet returns.

### Set Up the Verifier

The verifier needs its key material, a client identifier scheme, and a `CredentialValidator` that knows which issuers
to trust for each credential type. By default, issuers have to be trusted, a status is checked, and credentials have to
be valid, so **without trust anchors every presentation is rejected**.

```kotlin
--8<-- "docs/OpenId4VpVerifierExamples.kt:oid4vp-verifier-setup"
```

1. Trust anchors are configured per credential type. Here, the PID providers are filtered from the EU Lists of Trusted
   Entities (LoTE, ETSI TS 119 602) with a `LoTEFilterService`.
2. Token Status List entries are resolved with your `StatusListTokenResolver`, e.g. by fetching them over HTTP.

### Create the Request

Describe the credentials and claims you need, and let VC-K turn them into a DCQL query.

```kotlin
--8<-- "docs/OpenId4VpVerifierExamples.kt:oid4vp-verifier-request"
```

1. `CredentialPresentationRequestBuilder` builds the Digital Credentials Query Language (DCQL) request from typed
   credential and claim references.
2. Show `request.url` as a QR code, or open it as a deep link to the wallet. With `RequestByReference` or
   `SignedRequestByReference`, also serve the request object at your `request_uri`, with the parameters the wallet may
   have posted: `request.loadRequestObjectHttpResponse(walletParameters)`.

### Validate the Response

{% from 'annotations.jinja' import annotated %}

{% call annotated() %}
```kotlin
--8<-- "docs/OpenId4VpVerifierExamples.kt:oid4vp-verifier-response"
```

1. The response was not processed, e.g. because it is malformed or names an unknown state: answer the wallet's POST
   with a status other than success.
2. The wallet presented. The report says whether the response is accepted, with every check of every presentation.
3. The wallet declined, e.g. with `access_denied`. Escape the wallet's `error_description` before you display it.
4. Either result ends the request. For `direct_post` and `direct_post.jwt`, answer the wallet's POST of a processed
   response, optionally with a `redirect_uri` for the wallet.
{% endcall %}

Each `PreparedHttpResponse` is written out unchanged: its status, every header in `headers`, and `body`.

## Digital Credentials API

Describe the request with `DcApiRequestOptions` and offer it over one or more exchange protocols in a single browser
call. `DcApiVerifier` builds the request of each offered protocol: a typed `RequestedPresentation` becomes a DCQL
query for OpenID4VP and an ISO `DeviceRequest` for ISO/IEC 18013-7 Annex C, whose use cases carry the purpose hints of
the credential sets. To pass a raw DCQL query or `DeviceRequest` instead, use `DcApiPresentationRequest.Raw`.

{% call annotated() %}
```kotlin
--8<-- "docs/DcApiExamples.kt:dcapi-verifier-request"
```

1. `age_over_18`, or else `birth_date`, of a mobile driving licence.
2. Purpose hints end up in the use cases of the ISO `DeviceRequest`.
3. The name of a PID is requested as optional: the wallet may leave it out.
4. The registration certificate (WRPRC) of the relying party is given once, and VC-K encodes it for each protocol.
5. Every offered protocol becomes one request in the browser call; the wallet picks one.
{% endcall %}

Pass `browserRequest` to `navigator.credentials.get()` in the browser, and its result back to the verifier:

```kotlin
--8<-- "docs/DcApiExamples.kt:dcapi-verifier-response"
```

Browser support for the Digital Credentials API is still growing; see
[which browsers support it]({{ config.extra.links.dc_api_support }}).

## Trust in Your Relying Party

Wallets validate you, too: your access certificate (WRPAC), your registration certificates (WRPRC, ETSI TS 119 475),
and whether you are registered for the data you request.

* The access certificate authenticates the request. Pass its chain with the client identifier scheme, e.g.
  `ClientIdScheme.CertificateHash` or `ClientIdScheme.CertificateSanDns`, and sign the request object with its key.
* The registration certificate goes into the request options as `registrationCertificate`, as in the Digital
  Credentials API example above. Request only data it covers, or wallets with a strict policy reject the request.

[Wallet](wallet.md#trust-in-the-relying-party) describes the checks from the wallet's side.
