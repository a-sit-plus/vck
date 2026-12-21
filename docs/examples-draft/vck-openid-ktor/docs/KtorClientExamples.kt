// DRAFT, not compiled yet: see docs/examples-draft/README.md
package examples.docs

suspend fun ktorClients() {
    // --8<-- [start:ktor-client-setup]
    val httpClient = HttpClient {
    /* (1)! */install(HttpCookies) { storage = persistentCookiesStorage }
    }
    val issuance = OpenId4VciKtorClient(
        httpClient = httpClient,
        oauth2Client = OAuth2Client(clientId = walletClientId, redirectUrl = walletRedirectUrl),
        vciClient = OpenId4VciClient(proofCreators = listOf(JwtProofCreator(holderKeyMaterial, walletClientId))),
    )
    val presentation = OpenId4VpKtorHolder(httpClient = httpClient, keyMaterial = holderKeyMaterial, holder = holderAgent)

/* (2)! */val offer = issuance.loadCredentialOffer(credentialOfferUrl).getOrThrow()
    // --8<-- [end:ktor-client-setup]
}

suspend fun openId4VpKtorHolder() {
    // --8<-- [start:oid4vp-wallet-ktor]
    val wallet = OpenId4VpKtorHolder(
    /* (1)! */httpClient = httpClient,
        keyMaterial = holderKeyMaterial,
        holder = holderAgent,
        relyingPartyValidator = RelyingPartyValidator(
            RelyingPartyTrustAnchors(accessCertificates = wrpacAnchors, registrationCertificates = wrprcAnchors),
        ),
    )

/* (2)! */val relyingPartyPolicy = ValidationPolicy(
        trust = TrustPolicy.RequireAuthorizedSigner,
        status = StatusPolicy.ValidateIfPresent(signerTrust = TrustPolicy.RequireAuthorizedSigner),
        timeLeeway = 5.minutes,
        requireTimeliness = true,
    )
    val validation = wallet.startAuthorizationResponsePreparation(requestUrlFromQrOrDeepLink, relyingPartyPolicy)
        .getOrThrow()
    if (validation.validationReport.decision == ValidationDecision.REJECTED) {
    /* (3)! */showRejection(validation.validationReport.firstRejection(), validation.relyingParty?.untrustedRegistrations)
    }
    val preparation = validation.preparationState
    val matches = wallet.getMatchingCredentials(preparation).getOrThrow()

/* (4)! */when (val result = wallet.finalizeAuthorizationResponse(preparation).getOrThrow()) {
    /* (5)! */is OpenId4VpKtorHolder.AuthenticationSuccess -> result.redirectUri?.let { openBrowser(it) }
        is OpenId4VpKtorHolder.AuthenticationForward -> returnToBrowserDcApi(result.authenticationResponseResult)
    }
    // --8<-- [end:oid4vp-wallet-ktor]
}

suspend fun openId4VciKtorClient() {
    // --8<-- [start:oid4vci-wallet-ktor]
    val client = OpenId4VciKtorClient(
    /* (1)! */httpClient = httpClient,
        oauth2Client = OAuth2Client(clientId = walletClientId, redirectUrl = walletRedirectUrl),
        vciClient = OpenId4VciClient(proofCreators = listOf(JwtProofCreator(holderKeyMaterial, walletClientId))),
    /* (2)! */clientAttestation = ClientAttestation(attestedKeyMaterial) { loadWalletInstanceAttestation(it) },
    /* (3)! */issuerMetadataValidator = IssuerMetadataValidator(
            accessCertificates = wrpacAnchors,
            registrationCertificates = wrprcAnchors,
        ),
    )

    val offer = client.loadCredentialOffer(credentialOfferUrl).getOrThrow()
/* (4)! */val metadata = client.loadIssuerMetadata(offer.credentialIssuer, policy).getOrThrow()
    val credentials = client.parseCredentialMetadata(metadata).getOrThrow()
    val selectedCredential = credentials.first { it.credentialIdentifier in offer.configurationIds }

    when (val result = client.loadCredentialWithOfferReturningResult(offer, selectedCredential).getOrThrow()) {
        is CredentialIssuanceResult.OpenUrlForAuthnRequest -> {
        /* (5)! */storeProvisioningContext(result.context)
            openBrowser(result.url)
        }

        is CredentialIssuanceResult.Success -> store(result)
    }

/* (6)! */store(client.resumeWithAuthCode(redirectUrl, loadProvisioningContext()).getOrThrow())
    // --8<-- [end:oid4vci-wallet-ktor]
}

// --8<-- [start:oid4vci-wallet-store]
suspend fun store(result: CredentialIssuanceResult.Success) =
    result.prepareCredentialStorage(holderAgent, policy).getOrThrow().forEach { prepared ->
    /* (1)! */if (holderAgent.storeAccepted(prepared).getOrThrow().storedEntry == null) {
            if (prepared.validation.unacceptedCredential != null && userAccepts(prepared.validation.report))
            /* (2)! */holderAgent.storeAfterUserConsent(prepared).getOrThrow()
        }
    }
// --8<-- [end:oid4vci-wallet-store]
