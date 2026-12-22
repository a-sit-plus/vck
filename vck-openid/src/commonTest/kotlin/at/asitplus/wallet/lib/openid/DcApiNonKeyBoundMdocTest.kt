package at.asitplus.wallet.lib.openid

import at.asitplus.dcapi.request.verifier.CredentialRequestOptions
import at.asitplus.dcapi.request.verifier.DigitalCredentialGetRequest
import at.asitplus.openid.OpenIdConstants
import at.asitplus.openid.RequestParametersFrom
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.RequestedCredential
import at.asitplus.wallet.lib.RequestedPresentation
import at.asitplus.wallet.lib.agent.EphemeralKeyWithSelfSignedCert
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.Issuer
import at.asitplus.wallet.lib.agent.IssuerAgent
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_GIVEN_NAME
import at.asitplus.wallet.lib.data.MdocClaimReference
import at.asitplus.wallet.lib.data.rfc3986.toUri
import at.asitplus.wallet.lib.oidvci.OAuth2Exception
import at.asitplus.wallet.lib.openid.DummyCredentialDataProvider.issueIsoMdoc
import at.asitplus.wallet.lib.validation.CredentialValidationInput
import at.asitplus.wallet.lib.validation.HolderBindingPolicy
import at.asitplus.wallet.lib.validation.ValidationDecision
import io.kotest.matchers.collections.shouldBeSingleton
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.encodeToByteArray

/**
 * A wallet with an mdoc that is not bound to a device key (ISO/IEC FDIS 18013-5:2026, 11.4.2) answers typed requests of
 * a [DcApiVerifier] over the Digital Credentials API, with both exchange protocols.
 */
val DcApiNonKeyBoundMdocTest by matrixSuite {

    val callingOrigin = "https://example.com"

    fixture {
        runBlocking {
            val issuerKey = EphemeralKeyWithSelfSignedCert()
            val issuer = IssuerAgent(keyMaterial = issuerKey, identifier = "https://issuer.example.com/".toUri())
            val issuerSigned = issueIsoMdoc(issuer, EphemeralKeyWithoutCert())
                .shouldBeInstanceOf<Issuer.IssuedCredential.Iso>().issuerSigned.withoutKeyBinding(issuerKey)
            val holderAgent = HolderAgent(
                holderKeyResolver = { error("No key is resolved for a credential without holder binding") },
            )
            holderAgent.storeAccepted(
                holderAgent.prepareCredentialStorageBoundTo(
                    input = CredentialValidationInput.IsoMdoc(coseCompliantSerializer.encodeToByteArray(issuerSigned)),
                    scheme = AtomicAttribute2023,
                    policy = testPresentationPolicy.copy(holderBinding = HolderBindingPolicy.RequireNoKey),
                    expectedHolderKeys = emptySet(),
                ).getOrThrow()
            ).getOrThrow()
            val storedCredentialId = holderAgent.getCredentials().shouldNotBeNull().single().calcDcApiId()
            val verifierKey = EphemeralKeyWithoutCert()
            object {
                val holder = DcApiHolder(holder = holderAgent)
                val credentialIds = listOf(storedCredentialId)
                val verifier = DcApiVerifier(
                    keyMaterial = verifierKey,
                    clientIdScheme = ClientIdScheme.PreRegistered("dc-api-rp", "https://example.com/callback"),
                    presentationPolicy = testPresentationPolicy,
                )

                fun requestOptions(requireHolderBinding: Boolean) = DcApiRequestOptions(
                    RequestedPresentation.allOf(
                        RequestedCredential.Mdoc(
                            AtomicAttribute2023,
                            MdocClaimReference(AtomicAttribute2023, CLAIM_GIVEN_NAME),
                            requireHolderBinding = requireHolderBinding,
                        )
                    ),
                    responseMode = OpenIdConstants.ResponseMode.DcApi,
                    expectedOrigins = listOf(callingOrigin),
                )

                /** The request for [options] as the wallet receives it, after the browser passed it on as JSON. */
                suspend fun request(
                    options: DcApiRequestOptions,
                    protocol: DcApiCreationOptions,
                ): RequestParametersFrom.DcApiRequest {
                    val created = verifier.createAuthnRequest(options, protocol).getOrThrow()
                    val received = joseCompliantSerializer.decodeFromString<CredentialRequestOptions>(
                        joseCompliantSerializer.encodeToString(created)
                    )
                    return when (val request = received.digital.requests.shouldBeSingleton().single()) {
                        is DigitalCredentialGetRequest.IsoMdoc -> RequestParametersFrom.IsoMdocDcApi(
                            parameters = RequestParametersFrom.IsoMdocDcApi.IsoMdocRequestWrapper(request.data),
                            jsonString = "",
                            credentialIds = credentialIds,
                            callingOrigin = callingOrigin,
                        )

                        is DigitalCredentialGetRequest.OpenId4VpUnsigned ->
                            RequestParametersFrom.OpenId4VpDcApiUnsigned(
                                parameters = request.data,
                                jsonString = joseCompliantSerializer.encodeToString(request.data),
                                credentialIds = credentialIds,
                                callingPackageName = "com.example.app",
                                callingOrigin = callingOrigin,
                            )

                        else -> error("Unexpected request $request")
                    }
                }
            }
        }
    } - {
        "is presented and accepted if the request requires no holder binding" - { f ->
            listOf(DcApiCreationOptions.Iso180137AnnexC, DcApiCreationOptions.OpenId4VpUnsigned)
                .asData(nameFn = { "over ${it::class.simpleName}" }) test { protocol ->
                    val options = f.requestOptions(requireHolderBinding = false)
                    val request = f.request(options, protocol)

                    val state = f.holder.startAuthorizationResponsePreparation(request).getOrThrow()
                    val response = f.holder.finalizeAuthorizationResponse(state).getOrThrow()
                    val result = f.verifier.validateAuthnResponse(response, options.state, callingOrigin).getOrThrow()

                    when (result) {
                        is Iso180137AnnexCWrapper -> result.validationReport
                        else -> result.shouldBeInstanceOf<AuthnResponseResult.Success>().validationReport
                    }.decision shouldBe ValidationDecision.ACCEPTED
                }
        }

        test("is not presented over ISO/IEC 18013-7 Annex C if the request requires holder binding") { f ->
            val options = f.requestOptions(requireHolderBinding = true)
            val request = f.request(options, DcApiCreationOptions.Iso180137AnnexC)

            val state = f.holder.startAuthorizationResponsePreparation(request).getOrThrow()
            val response = f.holder.finalizeAuthorizationResponse(state)

            response.exceptionOrNull().shouldBeInstanceOf<OAuth2Exception.AccessDenied>()
        }

        test("is not presented over OpenID4VP if the request requires holder binding") { f ->
            val options = f.requestOptions(requireHolderBinding = true)
            val request = f.request(options, DcApiCreationOptions.OpenId4VpUnsigned)

            val state = f.holder.startAuthorizationResponsePreparation(request).getOrThrow()
            val response = f.holder.finalizeAuthorizationResponse(state).getOrThrow()
            val result = f.verifier.validateAuthnResponse(response, options.state, callingOrigin).getOrThrow()

            result.shouldBeInstanceOf<AuthnResponseResult.Error>()
        }
    }
}
