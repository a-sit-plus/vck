// DRAFT, not compiled yet: see docs/examples-draft/README.md
package examples.docs

suspend fun openId4VciWithoutKtor() {
    // --8<-- [start:oid4vci-wallet-protocol-client]
    val oauth2 = OAuth2ProtocolClient(oAuth2Client = OAuth2Client(clientId = walletClientId))
    val vci = OpenId4VciProtocolClient(
        oauth2ProtocolClient = oauth2,
        openId4VciClient = OpenId4VciClient(proofCreators = listOf(JwtProofCreator(holderKeyMaterial, walletClientId))),
        issuerMetadataValidator = IssuerMetadataValidator(
            accessCertificates = wrpacAnchors,
            registrationCertificates = wrprcAnchors,
        ),
    )

/* (1)! */val offer = execute(vci.loadCredentialOffer(credentialOfferUrl))
    val loaded = execute(vci.loadIssuerMetadata(offer.credentialIssuer, policy))
    val selected = vci.parseCredentialMetadata(loaded).getOrThrow()
        .first { it.credentialIdentifier in offer.configurationIds }
    val metadata = selected.issuerMetadata

    val authorizationServer = vci.selectAuthorizationServer(metadata, offer.credentialIssuer)
    val oauthMetadata = execute(oauth2.loadAuthorizationServerMetadata(authorizationServer))
/* (2)! */val preAuthorizedCode = requireNotNull(offer.grants?.preAuthorizedCode)
    val scope = selected.supportedCredentialFormat.scope
    val token = execute(
        oauth2.requestTokenWithPreAuthorizedCode(
            oauthMetadata = oauthMetadata,
            authorizationServer = preAuthorizedCode.authorizationServer ?: metadata.credentialIssuer,
            preAuthorizedCode = preAuthorizedCode.preAuthorizedCode,
            transactionCode = transactionCode,
            scope = scope,
            authorizationDetails = vci.buildAuthorizationDetails(
                setOf(selected.credentialIdentifier),
                metadata.authorizationServers,
            ),
            issuerMetadata = metadata,
        )
    )

    val received = vci.prepareCredentialRequests(
        metadata = metadata,
        tokenResponse = token.params,
        credentialFormats = setOf(selected.supportedCredentialFormat),
        previouslyRequestedScope = scope,
    ).getOrThrow().flatMap { prepared ->
        val nonce = vci.nonceRequest(metadata)?.let { execute(it) }
        val request = vci.createCredential(prepared, metadata, nonce).getOrThrow()
    /* (3)! */execute(vci.credentialRequest(request, metadata, token.params, prepared.credentialFormat))
    }

    val scheme = requireNotNull(vci.resolveCredentialScheme(selected.supportedCredentialFormat))
/* (4)! */val prepared = received.map { it.prepareCredentialStorage(holderAgent, scheme, policy).getOrThrow() }
    // --8<-- [end:oid4vci-wallet-protocol-client]
}
