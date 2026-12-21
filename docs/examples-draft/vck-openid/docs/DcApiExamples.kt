// DRAFT, not compiled yet: see docs/examples-draft/README.md
package examples.docs

suspend fun dcApiWallet() {
    // --8<-- [start:dcapi-wallet]
    val options = requestOptionsJson.decodeDigitalCredentialRequestOptions()
/* (1)! */val request = options.toRequestParametersFrom(
        selectedProtocol = platformSelection.protocol,
        credentialIds = platformSelection.credentialIds,
        callingOrigin = platformSelection.callingOrigin,
        callingPackageName = platformSelection.callingPackageName,
    )

    val dcApiHolder = DcApiHolder(
        keyMaterial = holderKeyMaterial,
        holder = holderAgent,
        relyingPartyValidator = relyingPartyValidator,
    )
/* (2)! */val validation = dcApiHolder.startAuthorizationResponsePreparation(request, relyingPartyPolicy).getOrThrow()
    val preparation = validation.preparationState
    val matches = dcApiHolder.getMatchingCredentials(preparation).getOrThrow()

/* (3)! */val response = dcApiHolder.finalizeAuthorizationResponse(preparation, selectedPresentation).getOrThrow()

    val androidResponseJson = response.toAndroidDcApiResponseJson()
/* (4)! */val iosResponseBytes = response.toIosIsoMdocResponseBytes()
    // --8<-- [end:dcapi-wallet]
}

suspend fun dcApiVerifier() {
    // --8<-- [start:dcapi-verifier-request]
/* (1)! */val mdl = RequestedCredential.Mdoc(
        MDL_DOCTYPE,
        ClaimSelection.Alternatives(
            setOf(MdocClaimReference(MDL_NAMESPACE, MobileDrivingLicenceDataElements.AGE_OVER_18)),
            setOf(MdocClaimReference(MDL_NAMESPACE, MobileDrivingLicenceDataElements.BIRTH_DATE)),
        ),
    )
    val pid = RequestedCredential.Mdoc(
        EU_PID_DOCTYPE,
        MdocClaimReference(EU_PID_DOCTYPE, EuPidDataElements.GIVEN_NAME),
        MdocClaimReference(EU_PID_DOCTYPE, EuPidDataElements.FAMILY_NAME),
    )
    val requestOptions = DcApiRequestOptions(
        RequestedPresentation(
            RequestedCredentialSet(
                options = listOf(setOf(mdl)),
            /* (2)! */purposeHints = mapOf(UseCase.PURPOSE_CONTROLLER_ISO to UseCase.PURPOSE_AGE_VERIFICATION),
            ),
        /* (3)! */RequestedCredentialSet.optional(setOf(pid)),
        ),
        expectedOrigins = listOf("https://verifier.example"),
    /* (4)! */registrationCertificate = RelyingPartyRegistrationCertificate(jwt = wrprcJwt, cwt = wrprcCwt),
    )
    val dcApiVerifier = DcApiVerifier(
        keyMaterial = wrpacKeyMaterial,
        clientIdScheme = ClientIdScheme.CertificateHash(wrpacChain, "https://verifier.example/callback"),
        credentialValidator = credentialValidator,
    )
    val browserRequest = dcApiVerifier.createAuthnRequest(
        requestOptions,
    /* (5)! */DcApiCreationOptions.OpenId4VpSigned,
        DcApiCreationOptions.Iso180137AnnexC,
    ).getOrThrow()
    // --8<-- [end:dcapi-verifier-request]

    // --8<-- [start:dcapi-verifier-response]
    val result = dcApiVerifier.validateAuthnResponse(
        input = browserResponseJson,
        externalId = requestOptions.state,
        expectedOrigin = "https://verifier.example",
    ).getOrThrow()
    // --8<-- [end:dcapi-verifier-response]
}
