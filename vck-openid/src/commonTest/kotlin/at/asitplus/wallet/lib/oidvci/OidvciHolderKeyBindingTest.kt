package at.asitplus.wallet.lib.oidvci

import at.asitplus.iso.IssuerSigned
import at.asitplus.openid.CredentialRequestProofSupported
import at.asitplus.openid.OpenIdConstants.ProofTypes
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.io.Base64UrlStrict
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.ISO_MDOC
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.PLAIN_JWT
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.SD_JWT
import at.asitplus.wallet.lib.data.CredentialRepresentation
import at.asitplus.wallet.sdjwt.HolderKeyBinding
import io.kotest.matchers.collections.shouldBeSingleton
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.matthewnelson.encoding.core.Decoder.Companion.decodeToByteArray
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.json.JsonObject

/** [OpenId4VciServer] needs a proof of possession as the [HolderKeyBinding] of the requested credential states. */
val OidvciHolderKeyBindingTest by matrixSuite {

    listOf(ISO_MDOC, SD_JWT, PLAIN_JWT).asData(nameFn = { "$it" }) - { representation ->

        listOf(
            HolderKeyBinding.REQUIRED to true,
            HolderKeyBinding.OPTIONAL to true,
            HolderKeyBinding.OPTIONAL to false,
            HolderKeyBinding.NONE to false,
        ).asData(
            nameFn = { (binding, withProof) -> "binding $binding, proof=$withProof: issues one credential" }
        ) test { (binding, withProof) ->
            val issuance = HolderKeyBindingIssuance(HolderKeyBindingScheme(binding))

            val response = issuance.requestCredential(representation, withProof)

            response.getOrThrow().shouldBeInstanceOf<OpenId4VciServer.CredentialResponse.Plain>()
                .response.credentials.shouldNotBeNull().shouldBeSingleton().single()
                .credentialString.shouldNotBeNull().isHolderBound(representation) shouldBe withProof
        }

        "binding REQUIRED: a request without a proof is rejected" {
            val issuance = HolderKeyBindingIssuance(HolderKeyBindingScheme(HolderKeyBinding.REQUIRED))

            val response = issuance.requestCredential(representation, withProof = false)

            response.exceptionOrNull().shouldBeInstanceOf<OAuth2Exception.InvalidProof>()
        }

        "binding NONE: a request with a proof is rejected" {
            val issuance = HolderKeyBindingIssuance(HolderKeyBindingScheme(HolderKeyBinding.NONE))

            val response = issuance.requestCredential(representation, withProof = true)

            response.exceptionOrNull().shouldBeInstanceOf<OAuth2Exception.InvalidCredentialRequest>()
        }

        "binding OPTIONAL: an invalid proof is rejected, not ignored" {
            val issuance = HolderKeyBindingIssuance(HolderKeyBindingScheme(HolderKeyBinding.OPTIONAL))

            val response = issuance.requestCredential(representation, withProof = true, clientNonce = "unknown nonce")

            response.exceptionOrNull().shouldBeInstanceOf<OAuth2Exception.InvalidNonce>()
        }

        listOf(true, false).asData(
            nameFn = { "a credential from the provider is not issued if its binding differs from proof=$it" }
        ) test { withProof ->
            val issuance = HolderKeyBindingIssuance(HolderKeyBindingScheme(HolderKeyBinding.OPTIONAL))
            val otherKey = EphemeralKeyWithoutCert().publicKey

            val response = issuance.requestCredential(representation, withProof) { requested ->
                if (requested == null) otherKey else null
            }

            response.exceptionOrNull().shouldBeInstanceOf<OAuth2Exception.CredentialRequestDenied>()
        }
    }
}

/** Requests a credential with exactly one proof or none, whatever the metadata of the issuer state. */
private suspend fun HolderKeyBindingIssuance.requestCredential(
    representation: CredentialRepresentation,
    withProof: Boolean,
    clientNonce: String? = null,
    selectKey: (PublicKey?) -> PublicKey? = { it },
) = run {
    val token = token(format(representation))
    val client = OpenId4VciClient(proofCreators = listOf(JwtProofCreator(EphemeralKeyWithoutCert(), "client")))
    val formatWithProof = format(representation).withSupportedProofTypes(
        mapOf(ProofTypes.JWT to CredentialRequestProofSupported(supportedSigningAlgorithms = listOf("ES256")))
    )
    val request = client.createCredential(
        tokenResponse = token,
        metadata = server.metadata.copy(
            supportedCredentialConfigurations = server.metadata.supportedCredentialConfigurations.mapValues {
                if (it.value == format(representation)) formatWithProof else it.value
            }
        ),
        credentialFormat = formatWithProof,
        clientNonce = clientNonce ?: nonce(),
    ).getOrThrow().single().shouldBeInstanceOf<OpenId4VciClient.CredentialRequest.Plain>()
    server.credential(
        authorizationHeader = token.toHttpHeaderValue(),
        params = if (withProof) request else request.copy(request = request.request.copy(proofs = null)),
        credentialDataProvider = holderKeyBindingProvider(selectKey),
    )
}

private suspend fun String.isHolderBound(representation: CredentialRepresentation): Boolean = when (representation) {
    ISO_MDOC -> coseCompliantSerializer.decodeFromByteArray<IssuerSigned>(decodeToByteArray(Base64UrlStrict))
        .issuerAuth.payload.shouldNotBeNull().deviceKeyInfo != null

    SD_JWT -> "cnf" in JwsCompact.Raw(substringBefore("~")).getPayload<JsonObject>()
    PLAIN_JWT -> "sub" in JwsCompact.Raw(this).getPayload<JsonObject>()
}
