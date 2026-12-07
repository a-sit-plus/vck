package at.asitplus.wallet.lib.openid

import at.asitplus.data.NonEmptyList.Companion.toNonEmptyList
import at.asitplus.openid.dcql.DCQLCredentialQueryList
import at.asitplus.openid.dcql.DCQLSdJwtCredentialQuery
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.RequestedCredential
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.RandomSource
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_GIVEN_NAME
import at.asitplus.wallet.lib.data.CredentialPresentationRequest
import at.asitplus.wallet.lib.data.JsonClaimReference
import at.asitplus.wallet.lib.data.MdocClaimReference
import at.asitplus.wallet.lib.es256Key
import at.asitplus.wallet.lib.openid.DummyCredentialDataProvider.issueAndStoreIsoMdoc
import at.asitplus.wallet.lib.openid.DummyCredentialDataProvider.issueAndStoreSdJwt
import at.asitplus.wallet.lib.validation.ValidatedPresentation
import com.benasher44.uuid.uuid4
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldBeSingleton
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.runBlocking

/**
 * The holder presents only credentials whose algorithms the verifier accepts by the `vp_formats_supported` of its
 * request (OpenID4VP 1.0, Appendix B), and the verifier checks those of the proofs of possession.
 */
val OpenId4VpAlgorithmNegotiationTest by matrixSuite {

    fixture {
        runBlocking {
            val es256HolderKey = EphemeralKeyWithoutCert(es256Key)
            val es384HolderKey = EphemeralKeyWithoutCert(configure = {
                ec {
                    curve = ECCurve.SECP_384_R_1
                    digest = Digest.SHA384
                }
            })
            // issued by ES256 issuers, bound to an ES256 key
            val es256Agent = HolderAgent(es256HolderKey).also {
                issueAndStoreSdJwt(it, es256HolderKey)
                issueAndStoreIsoMdoc(it, es256HolderKey)
            }
            // issued by an ES256 issuer, bound to an ES384 key
            val es384Agent = HolderAgent(es384HolderKey).also { issueAndStoreSdJwt(it, es384HolderKey) }
            object {
                val walletUrl = "https://example.com/wallet/${uuid4()}"
                val es256Holder = OpenId4VpHolder(holder = es256Agent, randomSource = RandomSource.Default)
                val es384Holder = OpenId4VpHolder(holder = es384Agent, randomSource = RandomSource.Default)

                /** A verifier that lists [algorithms] for every value of its `vp_formats_supported`. */
                fun verifier(vararg algorithms: SignatureAlgorithm) = OpenId4VpVerifier(
                    keyMaterial = EphemeralKeyWithoutCert.createBlocking(),
                    clientIdScheme = ClientIdScheme.RedirectUri("https://example.com/rp/${uuid4()}"),
                    supportedAlgorithms = algorithms.toSet(),
                    presentationPolicy = testPresentationPolicy,
                )

                suspend fun request(
                    verifier: OpenId4VpVerifier,
                    presentationRequest: CredentialPresentationRequest.DCQLRequest,
                ) = verifier.createAuthnRequest(
                    OpenId4VpRequestOptions(presentationRequest = presentationRequest),
                    CreationOptions.Query(walletUrl),
                ).getOrThrow().url

                val sdJwtRequest = CredentialPresentationRequestBuilder(
                    RequestedCredential.SdJwt(AtomicAttribute2023, JsonClaimReference(CLAIM_GIVEN_NAME))
                ).toDCQLRequest()

                val unboundSdJwtRequest = sdJwtRequest.let { request ->
                    CredentialPresentationRequest.DCQLRequest(
                        request.dcqlQuery.copy(
                            credentials = DCQLCredentialQueryList(
                                request.dcqlQuery.credentials.map {
                                    (it as DCQLSdJwtCredentialQuery).copy(requireCryptographicHolderBinding = false)
                                }.toNonEmptyList()
                            )
                        )
                    )
                }

                val mdocRequest = CredentialPresentationRequestBuilder(
                    RequestedCredential.Mdoc(
                        AtomicAttribute2023,
                        MdocClaimReference(AtomicAttribute2023, CLAIM_GIVEN_NAME),
                    )
                ).toDCQLRequest()
            }
        }
    } - {

        "SD-JWT VC of an ES256 issuer is not offered to a verifier accepting only ES384" {
            val authnRequest = it.request(it.verifier(EcdsaAlgorithm.withSHA384), it.sdJwtRequest)
            val state = it.es256Holder.prepareAuthorizationResponse(authnRequest).getOrThrow()

            val matching = it.es256Holder.getMatchingCredentials(state).getOrThrow()

            matching.matchingResult.credentials.shouldBeEmpty()
        }

        "mdoc of an ES256 issuer is not offered to a verifier accepting only ES384" {
            val authnRequest = it.request(it.verifier(EcdsaAlgorithm.withSHA384), it.mdocRequest)
            val state = it.es256Holder.prepareAuthorizationResponse(authnRequest).getOrThrow()

            val matching = it.es256Holder.getMatchingCredentials(state).getOrThrow()

            matching.matchingResult.credentials.shouldBeEmpty()
        }

        "SD-JWT VC bound to an ES384 key is not offered for kb-jwt_alg_values of ES256" {
            val authnRequest = it.request(it.verifier(EcdsaAlgorithm.withSHA256), it.sdJwtRequest)
            val state = it.es384Holder.prepareAuthorizationResponse(authnRequest).getOrThrow()

            val matching = it.es384Holder.getMatchingCredentials(state).getOrThrow()

            matching.matchingResult.credentials.shouldBeEmpty()
        }

        "SD-JWT VC bound to an ES384 key is offered without holder binding for kb-jwt_alg_values of ES256" {
            val authnRequest = it.request(it.verifier(EcdsaAlgorithm.withSHA256), it.unboundSdJwtRequest)
            val state = it.es384Holder.prepareAuthorizationResponse(authnRequest).getOrThrow()

            val matching = it.es384Holder.getMatchingCredentials(state).getOrThrow()

            matching.matchingResult.credentials.shouldBeSingleton()
        }

        "SD-JWT VC bound to an ES384 key is presented to a verifier accepting ES256 and ES384" {
            val verifier = it.verifier(EcdsaAlgorithm.withSHA256, EcdsaAlgorithm.withSHA384)
            val authnRequest = it.request(verifier, it.sdJwtRequest)

            val authnResponse = it.es384Holder.createAuthorizationResponse(authnRequest).getOrThrow()
                .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()

            verifier.validateAuthnResponse(authnResponse.url).getOrThrow()
                .singleAcceptedPresentation().shouldBeInstanceOf<ValidatedPresentation.SdJwt>()
        }

        "mdoc signed with ES256 by P-256 keys is presented to a verifier accepting only ESP256 (B.2.2)" {
            val verifier = it.verifier(EcdsaAlgorithm(Digest.SHA256, ECCurve.SECP_256_R_1))
            val authnRequest = it.request(verifier, it.mdocRequest)

            val authnResponse = it.es256Holder.createAuthorizationResponse(authnRequest).getOrThrow()
                .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()

            verifier.metadata.vpFormatsSupported?.msoMdoc?.deviceAuthAlgorithmInts shouldBe
                    setOf(CoseAlgorithm.Signature.ESP256.coseValue)
            verifier.validateAuthnResponse(authnResponse.url).getOrThrow()
                .singleAcceptedPresentation().shouldBeInstanceOf<ValidatedPresentation.MdocDocument>()
        }
    }
}
