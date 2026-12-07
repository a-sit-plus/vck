package at.asitplus.wallet.lib.openid

import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.ClaimSelection
import at.asitplus.wallet.lib.RequestedCredential
import at.asitplus.wallet.lib.agent.ClaimToBeIssued
import at.asitplus.wallet.lib.agent.CredentialToBeIssued
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.HolderKeyResolver
import at.asitplus.wallet.lib.agent.IssuerAgent
import at.asitplus.wallet.lib.agent.RandomSource
import at.asitplus.wallet.lib.agent.toStoreCredentialInput
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023
import at.asitplus.wallet.lib.data.CredentialPresentationRequest
import at.asitplus.wallet.lib.data.JsonClaimReference
import at.asitplus.wallet.lib.data.rfc3986.toUri
import at.asitplus.wallet.lib.extensions.supportedSdAlgorithms
import com.benasher44.uuid.uuid4
import io.kotest.matchers.collections.shouldBeIn
import io.kotest.matchers.collections.shouldBeSingleton
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

val OpenId4VpComplexSdJwtProtocolTest by matrixSuite {

    fixture {
        runBlocking {
            val randomRegion = uuid4().toString()
            val randomCountry = uuid4().toString()
            val holderKeyMaterial = EphemeralKeyWithoutCert()
            val holderAgent = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKeyMaterial)).also {
                it.storeForTest(
                    IssuerAgent(
                        identifier = "https://issuer.example.com/".toUri(),
                        randomSource = RandomSource.Default,
                        keyMaterial = EphemeralKeyWithoutCert(),
                    ).issueCredential(
                        CredentialToBeIssued.VcSd(
                            claims = listOf(
                                ClaimToBeIssued(
                                    CLAIM_ADDRESS, listOf(
                                        ClaimToBeIssued(CLAIM_ADDRESS_REGION, randomRegion),
                                        ClaimToBeIssued(CLAIM_ADDRESS_COUNTRY, randomCountry)
                                    )
                                )
                            ),
                            expiration = Clock.System.now().plus(5.minutes),
                            scheme = AtomicAttribute2023,
                            subjectPublicKey = holderKeyMaterial.publicKey,
                            userInfo = DummyUserProvider.user,
                            sdAlgorithm = supportedSdAlgorithms.random(),
                        )
                    ).getOrThrow().toStoreCredentialInput(),
                    holderKeyMaterial,
                )
            }
            val verifierKey = EphemeralKeyWithoutCert()
            object {

                val randomRegion = randomRegion
                val randomCountry = randomCountry

                val verifierKeyMaterial = verifierKey
                val clientId = "https://example.com/rp/${uuid4()}"
                val walletUrl = "https://example.com/wallet/${uuid4()}"

                val holderOid4vp = OpenId4VpHolder(
                    holder = holderAgent,
                    randomSource = RandomSource.Default,
                )
                val verifierOid4vp = OpenId4VpVerifier(
                    keyMaterial = verifierKeyMaterial,
                    clientIdScheme = ClientIdScheme.RedirectUri(clientId),
                    presentationPolicy = testPresentationPolicy,
                )
            }
        }
    } - {

        "Nested paths with DCQL in request options" {
            val requestedClaims = setOf(
                JsonClaimReference(CLAIM_ADDRESS, CLAIM_ADDRESS_REGION),
                JsonClaimReference(CLAIM_ADDRESS, CLAIM_ADDRESS_COUNTRY),
            )
            val requestOptions = OpenId4VpRequestOptions(
                presentationRequest = CredentialPresentationRequestBuilder(
                    RequestedCredential.SdJwt(AtomicAttribute2023, ClaimSelection.All(requestedClaims))
                ).toDCQLRequest()
            ).apply {
                (presentationRequest as? CredentialPresentationRequest.DCQLRequest)?.dcqlQuery.shouldNotBeNull().apply {
                    credentials.shouldBeSingleton().first().apply {
                        claims.shouldNotBeNull().forEach {
                            it.path.shouldNotBeNull().shouldHaveSize(2)
                        }
                    }
                }
            }
            val authnRequest = it.verifierOid4vp.createAuthnRequest(
                requestOptions,
                CreationOptions.Query(it.walletUrl)
            ).getOrThrow().url

            val authnResponse = it.holderOid4vp.createAuthorizationResponse(authnRequest).getOrThrow()
                .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()

            it.verifierOid4vp.validateAuthnResponse(authnResponse.url).getOrThrow()
                .singleAcceptedPresentation().sdJwtVc.apply {
                    CLAIM_ADDRESS shouldBeIn decoded.reconstructedJsonObject.keys
                    decoded.reconstructedJsonObject[CLAIM_ADDRESS].shouldNotBeNull().jsonObject.apply {
                        CLAIM_ADDRESS_REGION shouldBeIn this.keys
                        this[CLAIM_ADDRESS_COUNTRY].shouldNotBeNull().jsonPrimitive.content shouldBe it.randomCountry
                        this[CLAIM_ADDRESS_REGION].shouldNotBeNull().jsonPrimitive.content shouldBe it.randomRegion
                    }
                }
        }
    }
}


private const val CLAIM_ADDRESS = "address"
private const val CLAIM_ADDRESS_REGION = "region"
private const val CLAIM_ADDRESS_COUNTRY = "country"
