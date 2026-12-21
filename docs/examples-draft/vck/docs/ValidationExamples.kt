// DRAFT, not compiled yet: see docs/examples-draft/README.md
package examples.docs

fun credentialValidation() {
    // --8<-- [start:credential-validator]
    val credentialValidator = CredentialValidator(
        trustAnchors = CredentialTrustScopes(/* one CredentialTrustScope per credential type, e.g. from a LoTE */),
        statusValidator = StatusValidator(StatusListTokenResolver { uri -> fetchStatusListToken(uri) }),
    )
    val holderAgent = HolderAgent(keyMaterial = holderKeyMaterial, credentialValidator = credentialValidator)
    // --8<-- [end:credential-validator]

    // --8<-- [start:validation-policy]
    val policy = ValidationPolicy(
    /* (1)! */trust = TrustPolicy.RequireAuthorizedSigner,
    /* (2)! */status = StatusPolicy.ValidateIfPresent(signerTrust = TrustPolicy.RequireAuthorizedSigner),
        timeLeeway = 5.minutes,
    /* (3)! */requireTimeliness = true,
    /* (4)! */requiredClaims = RequiredClaimsPolicy.RequireMandatory,
    )
    // --8<-- [end:validation-policy]
}
