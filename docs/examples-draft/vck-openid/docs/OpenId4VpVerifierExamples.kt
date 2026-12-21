// DRAFT, not compiled yet: see docs/examples-draft/README.md
package examples.docs

suspend fun openId4VpVerifier() {
    // --8<-- [start:oid4vp-verifier-setup]
    val credentialValidator = CredentialValidator(
        trustAnchors = CredentialTrustScopes(
        /* (1)! */loteFilterService.credentialTrustScope(
                credentialIdentifiers = setOf(EuPidSdJwtScheme.sdJwtType),
                profile = LoteProfile.PID,
                source = "PID providers",
                lists = { authenticatedPidProviderLists() },
            ),
        ),
    /* (2)! */statusValidator = StatusValidator(StatusListTokenResolver { uri -> fetchStatusListToken(uri) }),
    )
    val verifier = OpenId4VpVerifier(
        keyMaterial = verifierKeyMaterial,
        clientIdScheme = ClientIdScheme.RedirectUri("https://rp.example/callback"),
        credentialValidator = credentialValidator,
    )
    // --8<-- [end:oid4vp-verifier-setup]

    // --8<-- [start:oid4vp-verifier-request]
    val request = verifier.createAuthnRequest(
        requestOptions = OpenId4VpRequestOptions(
            presentationRequest = CredentialPresentationRequestBuilder(
                RequestedCredential.SdJwt(
                    EuPidSdJwtScheme,
                    JsonClaimReference("given_name"),
                    JsonClaimReference("family_name"),
                )
        /* (1)! */).toDCQLRequest(),
        ),
    /* (2)! */creationOptions = OpenId4VpVerifier.CreationOptions.Query("openid4vp://authorize"),
    ).getOrThrow()
    // --8<-- [end:oid4vp-verifier-request]
}

suspend fun openId4VpVerifierResponse(): Any? {
    // --8<-- [start:oid4vp-verifier-response]
    val response = verifier.validateAuthnResponse(walletRedirectUrlOrDirectPostBody).getOrElse {
    /* (1)! */return badRequest(it)
    }
    when (response) {
    /* (2)! */is AuthnResponseResult.Success -> if (response.validationReport.decision == ValidationDecision.ACCEPTED) {
            response.presentationValidations.values.flatten().mapNotNull { it.presentation }
        } else showWhy(response.validationReport)
    /* (3)! */is AuthnResponseResult.Error -> response.error
    }
/* (4)! */val answer = directPostHttpResponse(redirectUri = "https://rp.example/result#response_code=$freshSecret")
    // --8<-- [end:oid4vp-verifier-response]
    return answer
}
