package examples.docs

import at.asitplus.openid.OidcUserInfo
import at.asitplus.openid.OidcUserInfoExtended
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.wallet.lib.HttpExchange
import at.asitplus.wallet.lib.PreparedHttpRequest
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.HolderKeyResolver
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.agent.PreparedCredentialStorage
import at.asitplus.wallet.lib.agent.TrustedCertificates
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.SD_JWT
import at.asitplus.wallet.lib.oauth2.AuthorizationServerFixture
import at.asitplus.wallet.lib.oauth2.OAuth2Client
import at.asitplus.wallet.lib.oauth2.OAuth2ProtocolClient
import at.asitplus.wallet.lib.oidvci.JwtProofCreator
import at.asitplus.wallet.lib.oidvci.OpenId4VciClient
import at.asitplus.wallet.lib.oidvci.OpenId4VciProtocolClient
import at.asitplus.wallet.lib.validation.IssuerMetadataValidator
import at.asitplus.wallet.lib.validation.ValidationDecision
import at.asitplus.wallet.lib.validation.ValidationPolicy
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.shouldBe
import io.ktor.http.ContentType
import io.ktor.http.Headers
import io.ktor.http.HttpHeaders
import io.ktor.http.URLBuilder
import kotlinx.serialization.encodeToString

/** A wallet that is issued credentials with its own HTTP client ([runner]), in the pre-authorized code flow. */
class PreAuthorizedWallet(
    private val walletClientId: String,
    private val holderKeyMaterial: KeyMaterial,
    private val holderAgent: HolderAgent,
    private val wrpacAnchors: TrustedCertificates,
    private val wrprcAnchors: TrustedCertificates,
    private val runner: ExchangeRunner,
) {
    private suspend fun <T> execute(exchange: HttpExchange<T>): T = runner.execute(exchange)

    suspend fun receive(
        credentialOfferUrl: String,
        transactionCode: String?,
        policy: ValidationPolicy,
    ): List<PreparedCredentialStorage> {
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
        return prepared
    }
}

/**
 * Asks the fixture's credential issuer for unsigned metadata only: it would sign them with a key no anchor covers, and
 * the wallet would reject them. Unsigned metadata are not authenticated at all.
 */
private fun PreparedHttpRequest.unsignedMetadataOnly() =
    if (!url.endsWith("/.well-known/openid-credential-issuer")) this
    else copy(headers = Headers.build { append(HttpHeaders.Accept, ContentType.Application.Json.toString()) })

val OpenId4VciExamples by testSuite {

    test("a wallet receives and validates the credential of a pre-authorized offer") {
        val fixture = AuthorizationServerFixture(requirePAR = false, popMethods = null)
        val holderKeyMaterial = EphemeralKeyWithoutCert()
        val wallet = PreAuthorizedWallet(
            walletClientId = "https://wallet.example/app",
            holderKeyMaterial = holderKeyMaterial,
            holderAgent = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKeyMaterial)),
            wrpacAnchors = { emptySet() },
            wrprcAnchors = { emptySet() },
            runner = ExchangeRunner { fixture.http.handle(it.unsignedMetadataOnly()) },
        )
        val offer = fixture.authorizationService.offerWithPreAuthnForUserForSchemes(
            user = OidcUserInfoExtended.fromOidcUserInfo(OidcUserInfo(subject = "subject")).getOrThrow(),
            credentialIssuer = fixture.openId4VciServer.metadata.credentialIssuer,
            schemes = setOf(AtomicAttribute2023 to SD_JWT),
        )
        val offerUrl = URLBuilder("openid-credential-offer://").apply {
            parameters.append("credential_offer", joseCompliantSerializer.encodeToString(offer))
        }.buildString()

        val prepared = wallet.receive(offerUrl, transactionCode = null, policy = integrityOnlyPolicy)

        prepared.shouldHaveSize(1).single().validation.report.decision shouldBe
                ValidationDecision.ACCEPTED
    }
}
