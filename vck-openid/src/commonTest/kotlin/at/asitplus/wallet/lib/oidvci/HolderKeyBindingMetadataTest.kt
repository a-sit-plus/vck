package at.asitplus.wallet.lib.oidvci

import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.IssuerAgent
import at.asitplus.wallet.lib.data.CredentialScheme
import at.asitplus.wallet.lib.data.ExtractedIsoMdocCredentialScheme
import at.asitplus.wallet.lib.data.ExtractedSdJwtCredentialScheme
import at.asitplus.wallet.lib.data.ExtractedVcJwtCredentialScheme
import at.asitplus.wallet.lib.data.rfc3986.toUri
import at.asitplus.wallet.lib.oauth2.SimpleAuthorizationService
import at.asitplus.wallet.sdjwt.HolderKeyBinding
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.maps.shouldNotBeEmpty
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe

/** [OpenId4VciServer] publishes how credentials are bound to a holder key (OpenID4VCI 1.0, 12.2.4). */
val HolderKeyBindingMetadataTest by matrixSuite {

    val identifier = "urn:test:holder-key-binding"
    fun mdoc(binding: HolderKeyBinding) =
        ExtractedIsoMdocCredentialScheme(identifier, identifier, setOf(), holderKeyBinding = binding)

    fun sdJwtVc(binding: HolderKeyBinding) =
        ExtractedSdJwtCredentialScheme(identifier, setOf(), holderKeyBinding = binding)

    fun vcJwt(binding: HolderKeyBinding) =
        ExtractedVcJwtCredentialScheme(identifier, setOf(), holderKeyBinding = binding)

    listOf(HolderKeyBinding.REQUIRED, HolderKeyBinding.OPTIONAL).asData(nameFn = { "binding $it" }) - { binding ->
        listOf(mdoc(binding) to "cose_key", sdJwtVc(binding) to "jwk", vcJwt(binding) to "did:key")
            .asData(nameFn = { "lists binding method ${it.second}, and proof types" }) test { (scheme, method) ->
                val configuration = serverFor(scheme).metadata.supportedCredentialConfigurations.values.single()

                configuration.supportedBindingMethods shouldBe setOf(method)
                configuration.supportedProofTypes.shouldNotBeNull().shouldNotBeEmpty()
            }
    }

    listOf(mdoc(HolderKeyBinding.NONE), sdJwtVc(HolderKeyBinding.NONE))
        .asData(nameFn = { "no binding, ${it::class.simpleName}: no binding methods, and no proof types" }) test {
            val configuration = serverFor(it).metadata.supportedCredentialConfigurations.values.single()

            configuration.supportedBindingMethods.shouldBeNull()
            configuration.supportedProofTypes.shouldBeNull()
        }

    "a W3C VC can't be offered without holder key binding" {
        val scheme = vcJwt(HolderKeyBinding.NONE)

        shouldThrow<IllegalArgumentException> { serverFor(scheme) }
    }
}

private fun serverFor(scheme: CredentialScheme) = OpenId4VciServer(
    authorizationService = SimpleAuthorizationService(strategy = CredentialAuthorizationServiceStrategy(setOf())),
    issuer = IssuerAgent(identifier = "https://issuer.example.com".toUri()),
    credentialSchemes = setOf(scheme),
)
