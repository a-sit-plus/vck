# Credential Validation

One API in the package `at.asitplus.wallet.lib.validation` validates credentials, presentations, relying parties and
credential issuers. `CredentialValidator`, `RelyingPartyValidator` and `IssuerMetadataValidator` return a
`ValidationReport` with every check, whose `decision` follows from the `ValidationPolicy` you choose.
{ .vck-lead }

## What Is Checked

* **Trust:** issuers, status list signers and relying parties are trusted through anchors configured per credential
  type, e.g. filtered from the EU Lists of Trusted Entities (LoTE, ETSI TS 119 602) with `LoTEFilterService`.
* **Status:** Token Status List entries are resolved with a `StatusValidator` and your `StatusListTokenResolver`.
* **Timeliness, holder binding and required claims**, e.g. the claims that the type metadata of a credential mark as
  mandatory.
* **Registration:** access certificates (WRPAC) and registration certificates (WRPRC, ETSI TS 119 475) of relying
  parties and credential issuers, including whether a relying party is registered for the data it requests.

## Set Up the Validator

Configure the trust anchors per credential type and the status list token resolver in a `CredentialValidator`, and
pass it to the `HolderAgent`, `OpenId4VpVerifier` or `DcApiVerifier`:

```kotlin
--8<-- "docs/ValidationExamples.kt:credential-validator"
```

## Choose a Policy

The `ValidationPolicy` has no defaults or presets: you choose whether signers have to be authorized by trust anchors,
whether a status is checked, and whether an expired or not yet valid credential is rejected.

```kotlin
--8<-- "docs/ValidationExamples.kt:validation-policy"
```

1. Signers have to be authorized by a trust anchor of the credential type.
2. Check the status if the credential references one, and require the status list's signer to be trusted, too.
3. Reject credentials that are expired or not yet valid, with the leeway above.
4. Reject credentials that lack a claim their type metadata mark as mandatory.

A relaxed policy lets a wallet show a report instead of rejecting, e.g. to warn about an untrusted relying party, or to
store a credential of an untrusted issuer after the user accepts it.

## Read the Report

Each check in a `ValidationReport` passed, failed with its cause, was blocked, or did not apply. The report lists its
`namedChecks` with the `Requirement` the policy put on each, so that you can display it as it was decided, including
the checks a relaxed policy tolerates. `firstRejection()` tells why a report was rejected.

## Limits

Certificate trust does not include RFC 5280 path building or revocation checks (CRL, OCSP); see
[Limitations](../overview/limitations.md).
