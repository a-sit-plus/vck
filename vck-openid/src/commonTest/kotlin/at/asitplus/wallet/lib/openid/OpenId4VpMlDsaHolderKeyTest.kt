package at.asitplus.wallet.lib.openid

import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm
import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.RequestedCredential
import at.asitplus.wallet.lib.agent.DEFAULT_SIGNATURE_ALGORITHM
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.RandomSource
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_GIVEN_NAME
import at.asitplus.wallet.lib.data.CredentialPresentationRequest
import at.asitplus.wallet.lib.data.JsonClaimReference
import at.asitplus.wallet.lib.data.MdocClaimReference
import at.asitplus.wallet.lib.openid.DummyCredentialDataProvider.issueAndStoreIsoMdoc
import at.asitplus.wallet.lib.openid.DummyCredentialDataProvider.issueAndStorePlainJwt
import at.asitplus.wallet.lib.openid.DummyCredentialDataProvider.issueAndStoreSdJwt
import at.asitplus.wallet.lib.validation.ValidatedPresentation
import com.benasher44.uuid.uuid4
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.runBlocking

/**
 * ML-DSA holder keys (RFC 9964) in all three formats: an AKP JWK in `cnf` of an SD-JWT VC, an AKP COSE_Key as
 * `deviceKey` of an mdoc, and a `did:key` in `sub` of a VC-JWT. Issuers sign with the default algorithm.
 */
val OpenId4VpMlDsaHolderKeyTest by matrixSuite {

    fixture {
        runBlocking {
            val holderKey = EphemeralKeyWithoutCert(configure = {
                mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_65 }
            })
            val agent = HolderAgent(holderKey).also {
                issueAndStoreSdJwt(it, holderKey)
                issueAndStoreIsoMdoc(it, holderKey)
                issueAndStorePlainJwt(it, holderKey)
            }
            object {
                val walletUrl = "https://example.com/wallet/${uuid4()}"
                val holder = OpenId4VpHolder(holder = agent, randomSource = RandomSource.Default)

                /** A verifier that lists [algorithms] for every value of its `vp_formats_supported`. */
                fun verifier(vararg algorithms: SignatureAlgorithm) = OpenId4VpVerifier(
                    keyMaterial = EphemeralKeyWithoutCert.createBlocking(),
                    clientIdScheme = ClientIdScheme.RedirectUri("https://example.com/rp/${uuid4()}"),
                    supportedAlgorithms = algorithms.toSet(),
                    presentationPolicy = testPresentationPolicy,
                )

                /** Accepts the issuers' algorithm and ML-DSA-65 for the holder key. */
                val verifier = verifier(DEFAULT_SIGNATURE_ALGORITHM, MlDsaSignatureAlgorithm.ML_DSA_65)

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

                val mdocRequest = CredentialPresentationRequestBuilder(
                    RequestedCredential.Mdoc(
                        AtomicAttribute2023,
                        MdocClaimReference(AtomicAttribute2023, CLAIM_GIVEN_NAME),
                    )
                ).toDCQLRequest()

                val vcJwtRequest = CredentialPresentationRequestBuilder(
                    RequestedCredential.VcJwt(AtomicAttribute2023)
                ).toDCQLRequest()
            }
        }
    } - {

        "SD-JWT VC with a key binding JWT signed with ML-DSA-65" {
            val authnRequest = it.request(it.verifier, it.sdJwtRequest)

            val authnResponse = it.holder.createAuthorizationResponse(authnRequest).getOrThrow()
                .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()

            it.verifier.validateAuthnResponse(authnResponse.url).getOrThrow()
                .singleAcceptedPresentation().shouldBeInstanceOf<ValidatedPresentation.SdJwt>()
        }

        "mdoc with a device signature with ML-DSA-65 (not standardized by ISO/IEC 18013-5)" {
            val authnRequest = it.request(it.verifier, it.mdocRequest)

            val authnResponse = it.holder.createAuthorizationResponse(authnRequest).getOrThrow()
                .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()

            it.verifier.validateAuthnResponse(authnResponse.url).getOrThrow()
                .singleAcceptedPresentation().shouldBeInstanceOf<ValidatedPresentation.MdocDocument>()
        }

        "VC-JWT in a presentation JWT signed with ML-DSA-65 (not standardized)" {
            val authnRequest = it.request(it.verifier, it.vcJwtRequest)

            val authnResponse = it.holder.createAuthorizationResponse(authnRequest).getOrThrow()
                .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()

            it.verifier.validateAuthnResponse(authnResponse.url).getOrThrow()
                .singleAcceptedPresentation().shouldBeInstanceOf<ValidatedPresentation.VpJwt>()
        }

        "credentials bound to an ML-DSA-65 key are not offered to a verifier not accepting it" {
            val authnRequest = it.request(it.verifier(DEFAULT_SIGNATURE_ALGORITHM), it.sdJwtRequest)
            val state = it.holder.prepareAuthorizationResponse(authnRequest).getOrThrow()

            val matching = it.holder.getMatchingCredentials(state).getOrThrow()

            matching.matchingResult.credentials.shouldBeEmpty()
        }
    }
}
