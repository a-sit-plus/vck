package at.asitplus.wallet.lib.ktor.openid

import at.asitplus.catching
import at.asitplus.openid.CredentialFormatEnum
import at.asitplus.openid.OpenId4VciClaimsPathPointer
import at.asitplus.openid.OpenIdConstants
import at.asitplus.openid.RequestParameters
import at.asitplus.openid.RequestParametersSerializer
import at.asitplus.openid.TokenRequestParameters
import at.asitplus.openid.decodeFromFormUrlEncoded
import at.asitplus.openid.toFormParameters
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.josef.ClientStatus
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.eupid.EU_PID_DOCTYPE
import at.asitplus.wallet.eupid.EuPidDataElements
import at.asitplus.wallet.eupidsdjwt.EU_PID_SD_JWT_METADATA_URL
import at.asitplus.wallet.eupidsdjwt.EU_PID_SD_JWT_VCT
import at.asitplus.wallet.eupidsdjwt.EuPidSdJwtDataElements
import at.asitplus.wallet.lib.agent.CredentialRenewalInfo
import at.asitplus.wallet.lib.agent.EphemeralKeyWithSelfSignedCert
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.FixedTimePeriodProvider
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.HolderKeyResolver
import at.asitplus.wallet.lib.agent.InMemoryIssuerCredentialStore
import at.asitplus.wallet.lib.agent.IssuerAgent
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.agent.RandomSource
import at.asitplus.wallet.lib.agent.StatusListAgent
import at.asitplus.wallet.lib.data.AttributeIndex
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.ISO_MDOC
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.SD_JWT
import at.asitplus.wallet.lib.data.CredentialRepresentation
import at.asitplus.wallet.lib.data.CredentialScheme
import at.asitplus.wallet.lib.data.StatusListCwt
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.IdentifierListInfo
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.RevocationList
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.primitives.TokenStatus
import at.asitplus.wallet.lib.data.rfc3986.toUri
import at.asitplus.wallet.lib.ktor.openid.TestUtils.credentialDataProviderFun
import at.asitplus.wallet.lib.ktor.openid.TestUtils.dummyUser
import at.asitplus.wallet.lib.ktor.openid.TestUtils.respond
import at.asitplus.wallet.lib.ktor.openid.TestUtils.respondOAuth2Error
import at.asitplus.wallet.lib.ktor.openid.TestUtils.respondResourceServerError
import at.asitplus.wallet.lib.ktor.openid.TestUtils.verifyIsoMdocCredential
import at.asitplus.wallet.lib.ktor.openid.TestUtils.verifySdJwtCredential
import at.asitplus.wallet.lib.oauth2.AttestationBasedClientAuthenticationService
import at.asitplus.wallet.lib.oauth2.ClientAttestation
import at.asitplus.wallet.lib.oauth2.OAuth2Client
import at.asitplus.wallet.lib.oauth2.SimpleAuthorizationService
import at.asitplus.wallet.lib.oauth2.TokenService
import at.asitplus.wallet.lib.oauth2.toHttpResponse
import at.asitplus.wallet.lib.oidvci.BuildClientAttestationJwt
import at.asitplus.wallet.lib.oidvci.CredentialAuthorizationServiceStrategy
import at.asitplus.wallet.lib.oidvci.JwtProofCreator
import at.asitplus.wallet.lib.oidvci.OpenId4VciClient
import at.asitplus.wallet.lib.oidvci.OpenId4VciServer
import at.asitplus.wallet.lib.oidvci.ProofValidator
import at.asitplus.wallet.lib.oidvci.toHttpResponse
import at.asitplus.wallet.lib.validation.CheckOutcome
import at.asitplus.wallet.lib.validation.CredentialChecks
import at.asitplus.wallet.lib.validation.CredentialValidationInput
import at.asitplus.wallet.lib.validation.CredentialValidator
import at.asitplus.wallet.lib.validation.RequiredClaimsPolicy
import at.asitplus.wallet.lib.validation.StatusPolicy
import at.asitplus.wallet.lib.validation.StatusValidator
import at.asitplus.wallet.lib.validation.TrustPolicy
import at.asitplus.wallet.lib.validation.ValidationDecision
import at.asitplus.wallet.lib.validation.ValidationPolicy
import com.benasher44.uuid.uuid4
import io.github.aakira.napier.Napier
import io.kotest.matchers.collections.shouldBeSingleton
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.collections.shouldNotContain
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.ktor.client.*
import io.ktor.client.engine.mock.*
import io.ktor.client.request.*
import io.ktor.http.*
import io.ktor.util.*
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.serialization.encodeToByteArray
import kotlinx.serialization.json.buildJsonObject

/**
 * Tests [OpenId4VciKtorClient] against [OpenId4VciServer] with our own internal [SimpleAuthorizationService].
 */
val OpenId4VciKtorClientTest by matrixSuite {

    data class Context(
        val credentialKeyMaterial: KeyMaterial,
        val clientAuthKeyMaterial: KeyMaterial,
        val mockEngine: MockEngine,
        val openId4VciServer: OpenId4VciServer,
        val authorizationService: SimpleAuthorizationService,
        val statusListIssuer: StatusListAgent,
        val client: OpenId4VciKtorClient,
    )

    suspend fun setup(
        scheme: CredentialScheme,
        representation: CredentialRepresentation,
        attributes: Map<String, String>,
        revocationKind: RevocationList.Kind = RevocationList.Kind.STATUS_LIST,
    ): Context {
        val walletProvider = TestWalletProvider()
        val credentialKeyMaterial = EphemeralKeyWithoutCert()
        val clientAuthKeyMaterial = EphemeralKeyWithoutCert()
        val credentialSchemes = setOf(scheme)
        val authorizationEndpointPath = "/authorize"
        val tokenEndpointPath = "/token"
        val credentialEndpointPath = "/credential"
        val nonceEndpointPath = "/nonce"
        val parEndpointPath = "/par"
        val challengeEndpointPath = "/challenge"
        val publicContext = "https://issuer.example.com"
        val authorizationService = SimpleAuthorizationService(
            strategy = CredentialAuthorizationServiceStrategy(credentialSchemes),
            publicContext = publicContext,
            authorizationEndpointPath = authorizationEndpointPath,
            tokenEndpointPath = tokenEndpointPath,
            pushedAuthorizationRequestEndpointPath = parEndpointPath,
            challengeEndpointPath = challengeEndpointPath,
            clientAuthenticationService = AttestationBasedClientAuthenticationService(
                clientAttestationValidator = walletProvider.clientAttestationValidator,
            ),
            tokenService = TokenService.jwt(
                keyMaterial = EphemeralKeyWithoutCert(),
                issueRefreshTokens = true
            ),
        )
        val issuerCredentialStore = InMemoryIssuerCredentialStore()
        val issuer = IssuerAgent(
            keyMaterial = EphemeralKeyWithSelfSignedCert(),
            issuerCredentialStore = issuerCredentialStore,
            identifier = "https://issuer.example.com/".toUri(),
            randomSource = RandomSource.Default
        )
        val statusListIssuer = StatusListAgent(
            keyMaterial = EphemeralKeyWithSelfSignedCert(),
            issuerCredentialStore = issuerCredentialStore,
        )
        val openId4VciServer = OpenId4VciServer(
            authorizationService = authorizationService,
            issuer = issuer,
            credentialSchemes = credentialSchemes,
            publicContext = publicContext,
            credentialEndpointPath = credentialEndpointPath,
            nonceEndpointPath = nonceEndpointPath,
            proofValidator = ProofValidator(
                publicContext = publicContext
            )
        )
        val mockEngine = MockEngine { request ->
            when {
                request.url.rawSegments.drop(1) == OpenIdConstants.WellKnownPaths.CredentialIssuer ->
                    respond(openId4VciServer.metadataHttpResponse(request.headers[HttpHeaders.Accept]).getOrThrow())

                request.url.rawSegments.drop(1) == OpenIdConstants.WellKnownPaths.OauthAuthorizationServer ->
                    respond(authorizationService.metadata().toHttpResponse())

                request.url.fullPath.startsWith(parEndpointPath) -> {
                    val requestBody = request.body.toByteArray().decodeToString()
                    val authnRequest: RequestParameters =
                        RequestParametersSerializer.decodeFormParameters(requestBody.toFormParameters())
                    authorizationService.parWithDpopNonce(authnRequest, request.toRequestInfo()).fold(
                        onSuccess = { respond(it.toHttpResponse()) },
                        onFailure = { respondOAuth2Error(it) }
                    )
                }

                request.url.fullPath.startsWith(authorizationEndpointPath) -> {
                    val requestBody = request.body.toByteArray().decodeToString()
                    val queryParameters: Map<String, String> =
                        request.url.parameters.toMap().entries.associate { it.key to it.value.first() }
                    val authnRequest: RequestParameters =
                        if (requestBody.isEmpty()) RequestParametersSerializer.decodeFormParameters(queryParameters)
                        else RequestParametersSerializer.decodeFormParameters(requestBody.toFormParameters())
                    authorizationService.authorize(authnRequest) { catching { dummyUser() } }.fold(
                        onSuccess = { respond(it.toHttpResponse()) },
                        onFailure = { respondOAuth2Error(it) }
                    )
                }

                request.url.fullPath.startsWith(tokenEndpointPath) -> {
                    val requestBody = request.body.toByteArray().decodeToString()
                    val params: TokenRequestParameters = requestBody.decodeFromFormUrlEncoded<TokenRequestParameters>()
                    authorizationService.tokenWithDpopNonce(params, request.toRequestInfo()).fold(
                        onSuccess = { respond(it.toHttpResponse()) },
                        onFailure = { respondOAuth2Error(it) }
                    )
                }

                request.url.fullPath.startsWith(nonceEndpointPath) -> {
                    respond(openId4VciServer.nonceWithDpopNonce().getOrThrow().toHttpResponse())
                }

                request.url.fullPath.startsWith(challengeEndpointPath) -> {
                    authorizationService.attestationChallenge().getOrThrow().shouldNotBeNull()
                        .let { respond(it.toHttpResponse()) }
                }

                request.url.fullPath.startsWith(credentialEndpointPath) -> {
                    val requestBody = request.body.toByteArray().decodeToString()
                    val authn = request.headers[HttpHeaders.Authorization].shouldNotBeNull()
                    openId4VciServer.credential(
                        authorizationHeader = authn,
                        params = OpenId4VciClient.CredentialRequest.parse(requestBody).getOrThrow(),
                        credentialDataProvider = credentialDataProviderFun(
                            scheme = scheme,
                            representation = representation,
                            attributes = attributes,
                            revocationKind = revocationKind,
                        ),
                        request = request.toRequestInfo(),
                    ).fold(
                        onSuccess = { respond(it.toHttpResponse()) },
                        onFailure = { respondResourceServerError(it, authn) }
                    )
                }

                else -> respondError(HttpStatusCode.NotFound)
                    .also { Napier.w("NOT MATCHED ${request.url.fullPath}") }
            }
        }
        val clientId = "https://example.com/rp"

        return Context(
            credentialKeyMaterial = credentialKeyMaterial,
            clientAuthKeyMaterial = clientAuthKeyMaterial,
            mockEngine = mockEngine,
            openId4VciServer = openId4VciServer,
            authorizationService = authorizationService,
            statusListIssuer = statusListIssuer,
            client = OpenId4VciKtorClient(
                httpClient = HttpClient(mockEngine),
                oauth2Client = OAuth2Client(clientId = clientId),
                vciClient = OpenId4VciClient(proofCreators = listOf(JwtProofCreator(credentialKeyMaterial, clientId))),
                clientAttestation = ClientAttestation(clientAuthKeyMaterial) {
                    catching {
                        BuildClientAttestationJwt(
                            walletProvider.signJwt,
                            clientId = clientId,
                            clientKey = clientAuthKeyMaterial.jsonWebKey,
                            clientStatus = ClientStatus(buildJsonObject {  }, Clock.System.now().plus(5.minutes)),
                        )
                    }
                },
            )
        )
    }

    "loadEuPidCredentialSdJwt" {
        val expectedFamilyName = uuid4().toString()
        val expectedAttributeName = EuPidSdJwtDataElements.FAMILY_NAME
        val euPidSdJwtScheme = AttributeIndex.resolveIdentifier(EU_PID_SD_JWT_VCT, SD_JWT)
        with(setup(euPidSdJwtScheme, SD_JWT, mapOf(expectedAttributeName to expectedFamilyName))) {
            var refreshTokenStore: CredentialRenewalInfo? = null

            // Load credential identifier infos from Issuing service
            val credentialIdentifierInfos = client.loadCredentialMetadata("https://issuer.example.com").getOrThrow()
            // just pick the first credential in SD-JWT that is available
            val selectedCredential = credentialIdentifierInfos
                .first { it.supportedCredentialFormat.format == CredentialFormatEnum.DC_SD_JWT }

            client.startProvisioningWithAuthRequestReturningResult(
                credentialIssuerUrl = "https://issuer.example.com",
                credentialIdentifierInfo = selectedCredential,
                reissuingStoreEntryId = 42L,
            ).getOrThrow().also {
                // Simulates the browser, handling authorization to get the authCode
                val httpClient = HttpClient(mockEngine) { followRedirects = false }
                val authCode = httpClient.get(it.url).headers[HttpHeaders.Location]
                client.resumeWithAuthCode(authCode!!, it.context).getOrThrow().also {
                    it.reissuingStoreEntryId shouldBe 42L
                    refreshTokenStore = it.issued.single().refreshToken!!
                    it.verifySdJwtCredential(
                        expectedAttributeName,
                        expectedFamilyName,
                        credentialKeyMaterial.publicKey
                    )
                }
            }

            refreshTokenStore.shouldNotBeNull()
            client.refreshCredentialReturningResult(refreshTokenStore).getOrThrow().also {
                it.verifySdJwtCredential(
                    expectedAttributeName,
                    expectedFamilyName,
                    credentialKeyMaterial.publicKey
                )
            }
        }
    }

    "a PID missing mandatory claims is stored only after the user's consent" {
        val euPidSdJwtScheme = AttributeIndex.resolveIdentifier(EU_PID_SD_JWT_VCT, SD_JWT)
        val attributes = mapOf(EuPidSdJwtDataElements.FAMILY_NAME to uuid4().toString())
        with(setup(euPidSdJwtScheme, SD_JWT, attributes)) {
            val selectedCredential = client.loadCredentialMetadata("https://issuer.example.com").getOrThrow()
                .first { it.supportedCredentialFormat.format == CredentialFormatEnum.DC_SD_JWT }
            val offer = authorizationService.offerWithPreAuthnForUserForSchemes(
                user = dummyUser(),
                credentialIssuer = openId4VciServer.metadata.credentialIssuer,
                schemes = setOf(euPidSdJwtScheme to SD_JWT),
            )
            val holder = HolderAgent(holderKeyResolver = HolderKeyResolver.single(credentialKeyMaterial))
            // The test issuer is not trusted, and its status list is not resolved
            val policy = ValidationPolicy(
                trust = TrustPolicy.IntegrityOnly,
                status = StatusPolicy.Skip,
                timeLeeway = 300.seconds,
                requireTimeliness = true,
                requiredClaims = RequiredClaimsPolicy.RequireMandatory,
            )
            val prepared = client.loadCredentialWithOfferReturningResult(offer, selectedCredential, null)
                .getOrThrow()
                .shouldBeInstanceOf<CredentialIssuanceResult.Success>()
                .prepareCredentialStorage(holder, policy).getOrThrow()
                .shouldBeSingleton().single()

            prepared.validation.report.decision shouldBe ValidationDecision.REJECTED
            prepared.renewalInfo.shouldNotBeNull()
            prepared.validation.report.checks.shouldBeInstanceOf<CredentialChecks>().requiredClaims.apply {
                outcome.shouldBeInstanceOf<CheckOutcome.Failed>()
                source shouldBe EU_PID_SD_JWT_METADATA_URL
                missing shouldContain OpenId4VciClaimsPathPointer(EuPidSdJwtDataElements.GIVEN_NAME)
                missing shouldNotContain OpenId4VciClaimsPathPointer(EuPidSdJwtDataElements.FAMILY_NAME)
            }

            holder.storeAccepted(prepared).getOrThrow().storedEntry.shouldBeNull()
            holder.storeAfterUserConsent(prepared).getOrThrow().storedEntry.shouldNotBeNull()
            holder.getCredentials().shouldNotBeNull().shouldBeSingleton()
        }
    }

    "loadEuPidCredentialIsoWithOfferIdentifierListRevocation" {
        val expectedAttributeValue = uuid4().toString()
        val expectedAttributeName = EuPidDataElements.GIVEN_NAME
        val euPidScheme = AttributeIndex.resolveIdentifier(EU_PID_DOCTYPE, ISO_MDOC)
        with(
            setup(
                scheme = euPidScheme,
                representation = ISO_MDOC,
                attributes = mapOf(expectedAttributeName to expectedAttributeValue),
                revocationKind = RevocationList.Kind.IDENTIFIER_LIST,
            )
        ) {
            val credentialIdentifierInfos = client.loadCredentialMetadata("https://issuer.example.com").getOrThrow()
            val selectedCredential = credentialIdentifierInfos
                .first { it.supportedCredentialFormat.format == CredentialFormatEnum.MSO_MDOC }

            val offer = authorizationService.offerWithPreAuthnForUserForSchemes(
                user = dummyUser(),
                credentialIssuer = openId4VciServer.metadata.credentialIssuer,
                schemes = setOf(euPidScheme to ISO_MDOC),
            )
            val issuerSigned = client.loadCredentialWithOfferReturningResult(offer, selectedCredential, null)
                .getOrThrow()
                .shouldBeInstanceOf<CredentialIssuanceResult.Success>()
                .verifyIsoMdocCredential(expectedAttributeName, expectedAttributeValue)

            val statusInfo = issuerSigned.issuerAuth.payload.shouldNotBeNull()
                .status.shouldNotBeNull().shouldBeInstanceOf<IdentifierListInfo>()

            val validator = CredentialValidator(
                statusValidator = StatusValidator(
                    {
                        StatusListCwt(
                            value = statusListIssuer.issueStatusListCwt(kind = RevocationList.Kind.IDENTIFIER_LIST),
                            resolvedAt = null,
                        )
                    }
                ),
            )
            val policy = ValidationPolicy(
                trust = TrustPolicy.IntegrityOnly,
                status = StatusPolicy.RequireClaim(signerTrust = TrustPolicy.IntegrityOnly),
                timeLeeway = 5.minutes,
                requireTimeliness = true,
            )
            suspend fun observedStatus() = validator.validate(
                CredentialValidationInput.IsoMdoc(coseCompliantSerializer.encodeToByteArray(issuerSigned)),
                policy,
            ).report.checks.shouldBeInstanceOf<CredentialChecks>().status.mechanisms.shouldBeSingleton().first()
                .observed

            observedStatus() shouldBe TokenStatus.Valid
            statusListIssuer.revokeCredentialByIdentifier(
                FixedTimePeriodProvider.timePeriod,
                statusInfo.identifier
            ) shouldBe true
            observedStatus() shouldBe TokenStatus.Invalid
        }
    }

    "loadEuPidCredentialIsoWithOffer" {
        val expectedAttributeValue = uuid4().toString()
        val expectedAttributeName = EuPidDataElements.GIVEN_NAME
        val euPidScheme = AttributeIndex.resolveIdentifier(EU_PID_DOCTYPE, ISO_MDOC)
        with(setup(euPidScheme, ISO_MDOC, mapOf(expectedAttributeName to expectedAttributeValue))) {
            var refreshTokenStore: CredentialRenewalInfo? = null
            // Load credential identifier infos from Issuing service
            val credentialIdentifierInfos = client.loadCredentialMetadata("https://issuer.example.com").getOrThrow()
            // just pick the first credential in MSO_MDOC that is available
            val selectedCredential = credentialIdentifierInfos
                .first { it.supportedCredentialFormat.format == CredentialFormatEnum.MSO_MDOC }

            val offer = authorizationService.offerWithPreAuthnForUserForSchemes(
                user = dummyUser(),
                credentialIssuer = openId4VciServer.metadata.credentialIssuer,
                schemes = setOf(euPidScheme to ISO_MDOC),
            )
            client.loadCredentialWithOfferReturningResult(offer, selectedCredential, null).getOrThrow().also {
                it.shouldBeInstanceOf<CredentialIssuanceResult.Success>().also {
                    refreshTokenStore = it.issued.single().refreshToken!!
                    it.verifyIsoMdocCredential(expectedAttributeName, expectedAttributeValue)
                }
            }
            refreshTokenStore.shouldNotBeNull()
            client.refreshCredentialReturningResult(refreshTokenStore).getOrThrow().also {
                it.verifyIsoMdocCredential(expectedAttributeName, expectedAttributeValue)
            }
        }
    }
}
