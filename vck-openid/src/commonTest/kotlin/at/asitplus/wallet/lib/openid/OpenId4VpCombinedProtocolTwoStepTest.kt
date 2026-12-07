package at.asitplus.wallet.lib.openid

import at.asitplus.openid.dcql.DCQLClaimsQueryResult
import at.asitplus.openid.dcql.DCQLCredentialQueryMatchingResult
import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.ClaimSelection
import at.asitplus.wallet.lib.RequestedCredential
import at.asitplus.wallet.lib.agent.DCQLMatchingResult
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.Holder
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.HolderKeyResolver
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.agent.RandomSource
import at.asitplus.wallet.lib.agent.SubjectCredentialStore
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023
import at.asitplus.wallet.lib.data.CredentialPresentation.DCQLPresentation
import at.asitplus.wallet.lib.data.CredentialPresentationRequest.DCQLRequest
import at.asitplus.wallet.lib.data.MdocClaimReference
import at.asitplus.wallet.lib.openid.DummyCredentialDataProvider.issueAndStoreIsoMdoc
import at.asitplus.wallet.lib.openid.DummyCredentialDataProvider.issueAndStoreSdJwt
import com.benasher44.uuid.uuid4
import io.kotest.assertions.throwables.shouldNotThrowAny
import io.kotest.matchers.collections.shouldBeSingleton
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.maps.shouldHaveSize
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.runBlocking

val OpenId4VpCombinedProtocolTwoStepTest by matrixSuite {

    fixture {
        object {
            val holderKeyMaterial: KeyMaterial = runBlocking { EphemeralKeyWithoutCert() }
            val verifierKeyMaterial: KeyMaterial = runBlocking { EphemeralKeyWithoutCert() }
            val clientId: String = "https://example.com/rp/${uuid4()}"
            val holderAgent = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKeyMaterial))
            val holderOid4vp: OpenId4VpHolder = OpenId4VpHolder(
                holder = holderAgent,
                randomSource = RandomSource.Default,
            )
            val verifierOid4vp: OpenId4VpVerifier = OpenId4VpVerifier(
                keyMaterial = verifierKeyMaterial,
                clientIdScheme = ClientIdScheme.RedirectUri(clientId),
            )
        }
    } - {

        test("matching: only credentials of the correct format are matched") {
            issueAndStoreIsoMdoc(it.holderAgent, it.holderKeyMaterial, AtomicAttribute2023)
            issueAndStoreIsoMdoc(it.holderAgent, it.holderKeyMaterial, AtomicAttribute2023)
            issueAndStoreSdJwt(it.holderAgent, it.holderKeyMaterial, AtomicAttribute2023)


            val authnRequest = it.verifierOid4vp.createAuthnRequest(
                requestOptions = OpenId4VpRequestOptions(
                    CredentialPresentationRequestBuilder(
                        RequestedCredential.Mdoc(AtomicAttribute2023)
                    ).toDCQLRequest(),
                ),
                creationOptions = CreationOptions.Query("https://example.com")
            ).getOrThrow().url

            val preparationState = it.holderOid4vp.prepareAuthorizationResponse(authnRequest)
                .getOrThrow()
            val dcqlRequest = preparationState.credentialPresentationRequest
                .shouldBeInstanceOf<DCQLRequest>()
            val credentialQueryId = dcqlRequest.dcqlQuery.credentials.first().id

            it.holderAgent.matchDCQLRequest(dcqlRequest)
                .also {
                    it.dcqlQueryMatchingResult.credentialMatchingResults.forEach {
                        it.value.shouldHaveSize(3)
                    }
                }.credentialQueryMatches[credentialQueryId]
                .shouldNotBeNull().apply {
                    this shouldHaveSize 2
                    forEach {
                        it.credential.shouldBeInstanceOf<SubjectCredentialStore.StoreEntry.Iso>()
                    }
                }
        }

        test("submission requirements need to match: all credentials matching a credential query should be presentable") {
            issueAndStoreIsoMdoc(it.holderAgent, it.holderKeyMaterial, AtomicAttribute2023)
            issueAndStoreIsoMdoc(it.holderAgent, it.holderKeyMaterial, AtomicAttribute2023)
            issueAndStoreSdJwt(it.holderAgent, it.holderKeyMaterial, AtomicAttribute2023)


            val authnRequest = it.verifierOid4vp.createAuthnRequest(
                requestOptions = OpenId4VpRequestOptions(
                    CredentialPresentationRequestBuilder(
                        RequestedCredential.Mdoc(AtomicAttribute2023)
                    ).toDCQLRequest(),
                ),
                creationOptions = CreationOptions.Query("https://example.com")
            ).getOrThrow().url

            val preparationState = it.holderOid4vp.prepareAuthorizationResponse(authnRequest)
                .getOrThrow()
            val dcqlRequest = preparationState.credentialPresentationRequest
                .shouldBeInstanceOf<DCQLRequest>()
            val credentialQueryId = dcqlRequest.dcqlQuery.credentials.first().id

            val matches = it.holderAgent.matchDCQLRequest(dcqlRequest)
                .also {
                    it.dcqlQueryMatchingResult.credentialMatchingResults.forEach {
                        it.value.shouldHaveSize(3) // 2x iso, 1x sdJwt
                    }
                }.credentialQueryMatches.also { it shouldHaveSize 1 }

            val credentialQueryMatches = matches[credentialQueryId].shouldNotBeNull()
                .also { it shouldHaveSize 2 }

            val fx = it
            credentialQueryMatches.forEach { match ->
                shouldNotThrowAny {
                    fx.holderOid4vp.finalizeAuthorizationResponse(
                        preparationState = preparationState,
                        credentialPresentation = DCQLPresentation(
                            presentationRequest = dcqlRequest,
                            credentialQuerySubmissions = mapOf(credentialQueryId to listOf(match))
                        )
                    ).getOrThrow()
                }
            }
        }

        test("submission requirements need to match: not all optional claims need to be presented") {
            issueAndStoreIsoMdoc(it.holderAgent, it.holderKeyMaterial, AtomicAttribute2023)

            val authnRequest = it.verifierOid4vp.createAuthnRequest(
                requestOptions = OpenId4VpRequestOptions(
                    CredentialPresentationRequestBuilder(
                        RequestedCredential.Mdoc(
                            AtomicAttribute2023,
                            claims = ClaimSelection.All(
                                ifAvailable = setOf(
                                    MdocClaimReference(AtomicAttribute2023, AtomicAttribute2023.CLAIM_FAMILY_NAME),
                                    MdocClaimReference(AtomicAttribute2023, AtomicAttribute2023.CLAIM_GIVEN_NAME),
                                ),
                            ),
                        )
                    ).toDCQLRequest(),
                ),
                creationOptions = CreationOptions.Query("https://example.com")
            ).getOrThrow().url

            val preparationState = it.holderOid4vp.prepareAuthorizationResponse(authnRequest)
                .getOrThrow()
            val dcqlRequest = preparationState.credentialPresentationRequest
                .shouldBeInstanceOf<DCQLRequest>()
            val credentialQueryId = dcqlRequest.dcqlQuery.credentials.first().id

            val matches = it.holderAgent.matchDCQLRequest(dcqlRequest)
                .also {
                    it.dcqlQueryMatchingResult.credentialMatchingResults.forEach {
                        it.value.shouldHaveSize(1)
                    }
                }.credentialQueryMatches.also { it shouldHaveSize 1 }

            val match = matches[credentialQueryId].shouldNotBeNull()
                .shouldBeSingleton().first()

            val givenNameOnly = match.matchingResult
                .shouldBeInstanceOf<DCQLCredentialQueryMatchingResult.ClaimsQueryResults>()
                .claimsQueryResults.filter {
                    it.shouldBeInstanceOf<DCQLClaimsQueryResult.IsoMdocResult>()
                        .claimName == AtomicAttribute2023.CLAIM_GIVEN_NAME
                }.also { it shouldHaveSize 1 }

            shouldNotThrowAny {
                it.holderOid4vp.finalizeAuthorizationResponse(
                    preparationState = preparationState,
                    credentialPresentation = DCQLPresentation(
                        presentationRequest = dcqlRequest,
                        credentialQuerySubmissions = mapOf(
                            credentialQueryId to listOf(
                                match.copy(
                                    matchingResult = DCQLCredentialQueryMatchingResult.ClaimsQueryResults(
                                        givenNameOnly
                                    )
                                )
                            )
                        )
                    )
                ).getOrThrow()
            }
        }


        test("submission requirements need to match: credentials not matching a credential query should not yield a valid submission") {
            issueAndStoreIsoMdoc(it.holderAgent, it.holderKeyMaterial, AtomicAttribute2023)
            issueAndStoreIsoMdoc(it.holderAgent, it.holderKeyMaterial, AtomicAttribute2023)
            issueAndStoreSdJwt(it.holderAgent, it.holderKeyMaterial, AtomicAttribute2023)

            val sdJwtRequest = CredentialPresentationRequestBuilder(
                RequestedCredential.SdJwt(AtomicAttribute2023)
            ).toDCQLRequest()

            val sdJwtMatches = it.holderAgent.matchDCQLRequest(sdJwtRequest)
                .also {
                    it.dcqlQueryMatchingResult.credentialMatchingResults.forEach {
                        it.value.shouldHaveSize(3)
                    }
                }.credentialQueryMatches.also {
                    it shouldHaveSize 1
                    it.values.first().shouldBeSingleton().first()
                        .credential.shouldBeInstanceOf<SubjectCredentialStore.StoreEntry.SdJwt>()
                }

            val authnRequest = it.verifierOid4vp.createAuthnRequest(
                requestOptions = OpenId4VpRequestOptions(
                    CredentialPresentationRequestBuilder(
                        RequestedCredential.Mdoc(AtomicAttribute2023)
                    ).toDCQLRequest(),
                ),
                creationOptions = CreationOptions.Query("https://example.com")
            ).getOrThrow().url

            val preparationState = it.holderOid4vp.prepareAuthorizationResponse(authnRequest)
                .getOrThrow()
            val dcqlRequest = preparationState.credentialPresentationRequest
                .shouldBeInstanceOf<DCQLRequest>()
            val credentialQueryId = dcqlRequest.dcqlQuery.credentials.first().id

            val matches = it.holderAgent.matchDCQLRequest(dcqlRequest)
                .also {
                    it.dcqlQueryMatchingResult.credentialMatchingResults.forEach {
                        it.value.shouldHaveSize(3)
                    }
                }.credentialQueryMatches.also { it shouldHaveSize 1 }

            matches[credentialQueryId].shouldNotBeNull().shouldHaveSize(2)

            it.holderOid4vp.finalizeAuthorizationResponse(
                preparationState = preparationState,
                credentialPresentation = DCQLPresentation(
                    presentationRequest = dcqlRequest,
                    credentialQuerySubmissions = sdJwtMatches
                )
            ).getOrThrow()
                .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()
                .error.shouldNotBeNull()
        }
    }
}

private suspend fun Holder.matchDCQLRequest(request: DCQLRequest) =
    matchPresentationRequestAgainstCredentialStore(request).getOrThrow()
        .shouldBeInstanceOf<DCQLMatchingResult<SubjectCredentialStore.StoreEntry>>()
        .matchingResult
