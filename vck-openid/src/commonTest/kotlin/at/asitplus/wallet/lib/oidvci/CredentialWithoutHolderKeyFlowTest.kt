package at.asitplus.wallet.lib.oidvci

import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.RequestedCredential
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.ISO_MDOC
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.PLAIN_JWT
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.SD_JWT
import at.asitplus.wallet.lib.data.CredentialRepresentation
import at.asitplus.wallet.lib.data.JsonClaimReference
import at.asitplus.wallet.lib.data.MdocClaimReference
import at.asitplus.wallet.lib.openid.AuthenticationResponseResult
import at.asitplus.wallet.lib.openid.ClientIdScheme
import at.asitplus.wallet.lib.openid.CreationOptions
import at.asitplus.wallet.lib.openid.CredentialPresentationRequestBuilder
import at.asitplus.wallet.lib.openid.OpenId4VpHolder
import at.asitplus.wallet.lib.openid.OpenId4VpRequestOptions
import at.asitplus.wallet.lib.openid.OpenId4VpVerifier
import at.asitplus.wallet.lib.openid.createAuthorizationResponse
import at.asitplus.wallet.lib.openid.singleAcceptedPresentation
import at.asitplus.wallet.lib.openid.testPresentationPolicy
import at.asitplus.wallet.lib.validation.ValidatedPresentation
import at.asitplus.wallet.sdjwt.HolderKeyBinding
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf

/**
 * A credential without a holder key is issued over OpenID4VCI, stored, presented over OpenID4VP, and verified. The wallet
 * has no key at all.
 */
val CredentialWithoutHolderKeyFlowTest by matrixSuite {

    listOf(ISO_MDOC, SD_JWT, PLAIN_JWT).asData(nameFn = { "$it is issued, stored, presented and accepted" }) test { representation ->
        val issuance = HolderKeyBindingIssuance(HolderKeyBindingScheme(HolderKeyBinding.NONE))
        val wallet = HolderAgent(holderKeyResolver = { error("The wallet has no key") })
        val verifier = OpenId4VpVerifier(
            keyMaterial = EphemeralKeyWithoutCert(),
            clientIdScheme = ClientIdScheme.RedirectUri("https://verifier.example.com/callback"),
            presentationPolicy = testPresentationPolicy,
        )
        issuance.issueTo(wallet, representation)
        val request = verifier.createAuthnRequest(
            OpenId4VpRequestOptions(
                CredentialPresentationRequestBuilder(requested(issuance.scheme, representation)).toDCQLRequest()
            ),
            CreationOptions.Query("https://wallet.example.com/"),
        ).getOrThrow().url

        val response = OpenId4VpHolder(holder = wallet).createAuthorizationResponse(request).getOrThrow()
            .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()
        val presentation = verifier.validateAuthnResponse(response.url).getOrThrow().singleAcceptedPresentation()

        when (representation) {
            ISO_MDOC -> presentation.shouldBeInstanceOf<ValidatedPresentation.MdocDocument>()
                .document.deviceSigned.shouldBeNull()

            SD_JWT -> presentation.shouldBeInstanceOf<ValidatedPresentation.SdJwt>().keyBinding.shouldBeNull()
            PLAIN_JWT -> presentation.shouldBeInstanceOf<ValidatedPresentation.VcJwt>()
        }
    }

    listOf(ISO_MDOC, SD_JWT, PLAIN_JWT).asData(nameFn = { "$it: a wallet with a proof creator follows the metadata" }) - { representation ->
        listOf(HolderKeyBinding.REQUIRED to true, HolderKeyBinding.OPTIONAL to true, HolderKeyBinding.NONE to false)
            .asData(nameFn = { (binding, sendsProof) -> "binding $binding: proof=$sendsProof" }) test { (binding, sendsProof) ->
                val issuance = HolderKeyBindingIssuance(HolderKeyBindingScheme(binding))
                val format = issuance.format(representation)
                val client = OpenId4VciClient(proofCreators = listOf(JwtProofCreator(EphemeralKeyWithoutCert(), "client")))

                val request = client.createCredential(
                    tokenResponse = issuance.token(format),
                    metadata = issuance.server.metadata,
                    credentialFormat = format,
                    clientNonce = issuance.nonce(),
                ).getOrThrow().single()

                (request.shouldBeInstanceOf<OpenId4VciClient.CredentialRequest.Plain>().request.proofs != null) shouldBe
                        sendsProof
            }
    }
}

/** Issues a credential to a client that can create no proof, and stores it in [wallet]. */
private suspend fun HolderKeyBindingIssuance.issueTo(wallet: HolderAgent, representation: CredentialRepresentation) {
    val client = OpenId4VciClient(proofCreators = emptyList())
    val token = token(format(representation))
    val request = client.createCredential(
        tokenResponse = token,
        metadata = server.metadata,
        credentialFormat = format(representation),
    ).getOrThrow().single()
    val response = server.credential(token.toHttpHeaderValue(), request, holderKeyBindingProvider()).getOrThrow()
    val received = client.decodeCredentialResponse(response, request, representation).getOrThrow().single()
    val prepared = received.prepareCredentialStorage(wallet, scheme, testPresentationPolicy).getOrThrow()
    wallet.storeAccepted(prepared).getOrThrow().storedEntry.shouldNotBeNull()
}

private fun requested(scheme: HolderKeyBindingScheme, representation: CredentialRepresentation) =
    when (representation) {
        ISO_MDOC -> RequestedCredential.Mdoc(
            scheme,
            MdocClaimReference(scheme, HolderKeyBindingScheme.CLAIM),
            requireHolderBinding = false,
        )

        SD_JWT -> RequestedCredential.SdJwt(
            scheme,
            JsonClaimReference(HolderKeyBindingScheme.CLAIM),
            requireHolderBinding = false,
        )

        PLAIN_JWT -> RequestedCredential.VcJwt(
            scheme,
            JsonClaimReference("credentialSubject", HolderKeyBindingScheme.CLAIM),
            requireHolderBinding = false,
        )
    }
