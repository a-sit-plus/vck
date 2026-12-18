package at.asitplus.wallet.lib.oidvci

import at.asitplus.openid.OpenIdAuthorizationDetails
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.PLAIN_JWT
import io.kotest.assertions.throwables.shouldNotThrowAny
import io.kotest.assertions.throwables.shouldThrow

val CredentialAuthorizationServiceStrategyTest by matrixSuite {

    val strategy = CredentialAuthorizationServiceStrategy(setOf(AtomicAttribute2023))
    val supported = OpenIdAuthorizationDetails(
        credentialConfigurationId = DefaultCredentialSchemeMapper().toCredentialIdentifier(AtomicAttribute2023, PLAIN_JWT)
    )
    val unsupported = OpenIdAuthorizationDetails(credentialConfigurationId = "unsupported")

    test("authorization details that are all supported are accepted") {
        val authorizationDetails = listOf(supported)

        shouldNotThrowAny {
            strategy.validateAuthorizationDetails(authorizationDetails)
        }
    }

    test("authorization details with one unsupported entry are rejected, also next to a supported one") {
        val authorizationDetails = listOf(supported, unsupported)

        shouldThrow<OAuth2Exception.InvalidAuthorizationDetails> {
            strategy.validateAuthorizationDetails(authorizationDetails)
        }
    }

    test("empty authorization details are rejected") {
        val authorizationDetails = listOf<OpenIdAuthorizationDetails>()

        shouldThrow<OAuth2Exception.InvalidAuthorizationDetails> {
            strategy.validateAuthorizationDetails(authorizationDetails)
        }
    }
}
