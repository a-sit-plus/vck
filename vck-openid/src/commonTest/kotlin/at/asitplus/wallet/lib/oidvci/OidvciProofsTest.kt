package at.asitplus.wallet.lib.oidvci

import at.asitplus.catching
import at.asitplus.openid.IssuerMetadata
import at.asitplus.openid.OidcUserInfoExtended
import at.asitplus.openid.RequestParameters
import at.asitplus.openid.SupportedCredentialFormatIsoMdoc
import at.asitplus.openid.SupportedCredentialFormatSdJwt
import at.asitplus.openid.SupportedCredentialFormatW3cVcJsonLd
import at.asitplus.openid.SupportedCredentialFormatW3cVcJwt
import at.asitplus.openid.SupportedCredentialFormatW3cVcJwtJsonLd
import at.asitplus.openid.TokenResponseParameters
import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.IssuerAgent
import at.asitplus.wallet.lib.agent.RandomSource
import at.asitplus.wallet.lib.data.AttributeIndex
import at.asitplus.wallet.lib.data.ConstantIndex
import at.asitplus.wallet.lib.data.rfc3986.toUri
import at.asitplus.wallet.lib.oauth2.OAuth2Client
import at.asitplus.wallet.lib.oauth2.SimpleAuthorizationService
import at.asitplus.wallet.lib.openid.AuthenticationResponseResult
import at.asitplus.wallet.lib.openid.HolderKeyType
import com.benasher44.uuid.uuid4
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.runBlocking

val OidvciProofsTest by matrixSuite {
    HolderKeyType.entries.asData(nameFn = { "$it" }) - { holderKeyType ->

        fixture {
            object {
                val authorizationService = SimpleAuthorizationService(
                    requirePushedAuthorizationRequests = false,
                    strategy = CredentialAuthorizationServiceStrategy(AttributeIndex.schemeSet),
                )
                val oauth2Client = OAuth2Client()
                var issuer = OpenId4VciServer(
                    authorizationService = authorizationService,
                    issuer = IssuerAgent(
                        keyMaterial = runBlocking { EphemeralKeyWithoutCert() },
                        identifier = "https://issuer.example.com".toUri(),
                        randomSource = RandomSource.Default
                    ),
                    credentialSchemes = AttributeIndex.schemeSet,
                    proofValidator = ProofValidator(supportedAlgorithms = holderKeyType.acceptedProofAlgorithms),
                )
                val state = uuid4().toString()

                suspend fun getToken(scope: String): TokenResponseParameters {
                    val authnRequest = oauth2Client.createAuthRequestJar(
                        state = state,
                        scope = scope,
                        resource = issuer.metadata.credentialIssuer
                    )
                    val input = authnRequest as RequestParameters
                    val authnResponse = authorizationService.authorize(input) {
                        catching {
                            OidcUserInfoExtended.deserialize("{\"sub\": \"foo\"}").getOrThrow()
                        }
                    }.getOrThrow()
                        .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()
                    val code = authnResponse.params?.code.shouldNotBeNull()
                    val tokenRequest = oauth2Client.createTokenRequestParameters(
                        state = state,
                        authorization = OAuth2Client.AuthorizationForToken.Code(code),
                        scope = scope,
                        resource = issuer.metadata.credentialIssuer
                    )
                    return authorizationService.token(tokenRequest, null).getOrThrow()
                }

                var client = OpenId4VciClient(
                    proofCreators = listOf(
                        JwtProofCreator(runBlocking { holderKeyType.create() }, oauth2Client.clientId)
                    )
                )
            }
        } - {
            test("Do not send any proof when Issuer doesn't support any types") {
                val requestOptions = OpenId4VciClient.RequestOptions(
                    ConstantIndex.AtomicAttribute2023,
                    ConstantIndex.CredentialRepresentation.PLAIN_JWT
                )
                // Without holder binding, both metadata parameters must be omitted.
                val metadataWithoutBinding = it.issuer.metadata.withoutKeyBinding()
                val credentialFormat = OpenId4VciClient
                    .selectSupportedCredentialFormat(requestOptions, metadataWithoutBinding)
                        .shouldNotBeNull()
                val scope = credentialFormat.scope.shouldNotBeNull()
                val token = it.getToken(scope)
                val clientNonce = it.issuer.nonceWithDpopNonce().getOrThrow().response.clientNonce

                it.client.createCredential(
                    tokenResponse = token,
                    metadata = metadataWithoutBinding,
                    credentialFormat = credentialFormat,
                    clientNonce = clientNonce
                ).getOrThrow().forEach { request ->
                    request.shouldBeInstanceOf<OpenId4VciClient.CredentialRequest.Plain>().apply {
                        this.request.proofs.shouldBeNull()
                        holderBindingRequired shouldBe false
                    }
                }
            }

            test("Do send a proof when Issuer supports a type") {
                val requestOptions = OpenId4VciClient.RequestOptions(
                    ConstantIndex.AtomicAttribute2023,
                    ConstantIndex.CredentialRepresentation.PLAIN_JWT
                )
                val credentialFormat = OpenId4VciClient
                    .selectSupportedCredentialFormat(requestOptions, it.issuer.metadata)
                        .shouldNotBeNull()
                val scope = credentialFormat.scope.shouldNotBeNull()
                val token = it.getToken(scope)
                val clientNonce = it.issuer.nonceWithDpopNonce().getOrThrow().response.clientNonce

                it.client.createCredential(
                    tokenResponse = token,
                    metadata = it.issuer.metadata,
                    credentialFormat = credentialFormat,
                    clientNonce = clientNonce
                ).getOrThrow().forEach { request ->
                    request.shouldBeInstanceOf<OpenId4VciClient.CredentialRequest.Plain>().apply {
                        this.request.proofs.shouldNotBeNull()
                    }
                    /** Validation of the flow with correct proof happens in [OidvciCodeFlowTest] and others */
                }
            }
        }
    }
}

private fun IssuerMetadata.withoutKeyBinding(): IssuerMetadata = copy(
    supportedCredentialConfigurations = supportedCredentialConfigurations.mapValues {
        when (val format = it.value) {
            is SupportedCredentialFormatIsoMdoc -> format.copy(
                supportedBindingMethods = null,
                supportedProofTypes = null,
            )

            is SupportedCredentialFormatSdJwt -> format.copy(
                supportedBindingMethods = null,
                supportedProofTypes = null,
            )

            is SupportedCredentialFormatW3cVcJsonLd -> format.copy(
                supportedBindingMethods = null,
                supportedProofTypes = null,
            )

            is SupportedCredentialFormatW3cVcJwt -> format.copy(
                supportedBindingMethods = null,
                supportedProofTypes = null,
            )

            is SupportedCredentialFormatW3cVcJwtJsonLd -> format.copy(
                supportedBindingMethods = null,
                supportedProofTypes = null,
            )
        }
    }.toMap()
)