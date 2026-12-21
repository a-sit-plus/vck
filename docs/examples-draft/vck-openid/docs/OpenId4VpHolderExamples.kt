// DRAFT, not compiled yet: see docs/examples-draft/README.md
package examples.docs

suspend fun openId4VpHolderWithoutKtor() {
    // --8<-- [start:oid4vp-wallet-protocol-client]
    val holder = OpenId4VpHolder(
        holder = holderAgent,
        relyingPartyValidator = RelyingPartyValidator(
            RelyingPartyTrustAnchors(accessCertificates = wrpacAnchors, registrationCertificates = wrprcAnchors),
        ),
    )
    val client = OpenId4VpProtocolClient(holder)

/* (1)! */val relyingPartyPolicy = ValidationPolicy(
        trust = TrustPolicy.RequireAuthorizedSigner,
        status = StatusPolicy.ValidateIfPresent(signerTrust = TrustPolicy.RequireAuthorizedSigner),
        timeLeeway = 5.minutes,
        requireTimeliness = true,
    )
/* (2)! */val validation = execute(client.prepareAuthorizationResponse(requestUrlFromQrOrDeepLink, relyingPartyPolicy))
    if (validation.validationReport.decision == ValidationDecision.REJECTED) {
    /* (3)! */showRejection(validation.validationReport.firstRejection(), validation.relyingParty?.untrustedRegistrations)
    }
    val preparation = validation.preparationState
    val matches = holder.getMatchingCredentials(preparation).getOrThrow()

/* (4)! */when (val response = holder.finalizeAuthorizationResponse(preparation).getOrThrow()) {
        is AuthenticationResponseResult.Redirect -> openBrowser(response.url)
    /* (5)! */is AuthenticationResponseResult.Post -> execute(client.sendAuthorizationResponse(response))
            ?.let { openBrowser(it) }
        is AuthenticationResponseResult.DcApi -> returnToBrowserDcApi(response)
    }
    // --8<-- [end:oid4vp-wallet-protocol-client]
}
