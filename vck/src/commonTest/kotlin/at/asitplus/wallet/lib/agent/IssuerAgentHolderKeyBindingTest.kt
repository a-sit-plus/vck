package at.asitplus.wallet.lib.agent

import at.asitplus.iso.KeyAuthorization
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.ISO_MDOC
import at.asitplus.wallet.lib.data.IsoMdocCredentialScheme
import at.asitplus.wallet.lib.validation.HolderBindingPolicy
import at.asitplus.wallet.lib.validation.ValidationDecision.ACCEPTED
import at.asitplus.wallet.lib.validation.ValidationDecision.REJECTED
import at.asitplus.wallet.lib.validation.input
import at.asitplus.wallet.lib.validation.issuance
import at.asitplus.wallet.lib.validation.scheme
import at.asitplus.wallet.lib.validation.strictPolicy
import at.asitplus.wallet.mdl.MDL_DOCTYPE
import at.asitplus.wallet.sdjwt.HolderKeyBinding
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf

/** [IssuerAgent] binds credentials to a holder key as the [HolderKeyBinding] of their scheme states. */
val IssuerAgentHolderKeyBindingTest by matrixSuite {

    listOf(
        Triple(HolderKeyBinding.REQUIRED, true, true),
        Triple(HolderKeyBinding.REQUIRED, false, false),
        Triple(HolderKeyBinding.OPTIONAL, true, true),
        Triple(HolderKeyBinding.OPTIONAL, false, true),
        Triple(HolderKeyBinding.NONE, true, false),
        Triple(HolderKeyBinding.NONE, false, true),
    ).asData(
        nameFn = { (binding, hasKey, issued) -> "binding $binding, key=$hasKey: issued=$issued" }
    ) - { (binding, hasKey, isIssued) ->
        "mdoc" {
            val issuance = issuance()
            val credential = mdoc(TestScheme(binding), issuance.holderKey.publicKey.takeIf { hasKey })

            val result = issuance.issuer.issueCredential(credential)

            result.isSuccess shouldBe isIssued
            result.getOrNull()?.shouldBeInstanceOf<Issuer.IssuedCredential.Iso>()?.apply {
                (subjectPublicKey != null) shouldBe hasKey
                (issuerSigned.issuerAuth.payload.shouldNotBeNull().deviceKeyInfo != null) shouldBe hasKey
            }
        }
    }

    "an mdoc without a device key is accepted only if no holder key is required" {
        val issuance = issuance()
        val issued = issuance.issuer.issueCredential(mdoc(TestScheme(HolderKeyBinding.NONE), null)).getOrThrow()

        val decisions = listOf(HolderBindingPolicy.RequireNoKey, HolderBindingPolicy.RequireExpectedKey).map {
            issuance.validator()
                .validate(issued.input(), strictPolicy.copy(holderBinding = it), issuance.context())
                .report.decision
        }

        decisions shouldBe listOf(ACCEPTED, REJECTED)
    }

    "an mDL is not issued without a device key, whatever its scheme states" {
        val credential = mdoc(TestScheme(HolderKeyBinding.OPTIONAL, isoDocType = MDL_DOCTYPE), null)

        val result = issuance().issuer.issueCredential(credential)

        result.exceptionOrNull().shouldBeInstanceOf<IllegalArgumentException>()
    }

    "key authorizations need a device key" {
        val credential = mdoc(TestScheme(HolderKeyBinding.OPTIONAL), null)

        shouldThrow<IllegalArgumentException> {
            credential.copy(keyAuthorizations = KeyAuthorization(namespaces = arrayOf("org.example")))
        }
    }
}

/** The scheme of the test credentials with another holder key binding, or another `docType`. */
private class TestScheme(
    override val holderKeyBinding: HolderKeyBinding,
    override val isoDocType: String = scheme.isoDocType,
) : IsoMdocCredentialScheme {
    override val isoNamespace: String = scheme.isoNamespace
}

private suspend fun mdoc(testScheme: TestScheme, subjectPublicKey: PublicKey?) = DummyCredentialDataProvider
    .getCredential(EphemeralKeyWithoutCert().publicKey, scheme, ISO_MDOC).getOrThrow()
    .shouldBeInstanceOf<CredentialToBeIssued.Iso>()
    .copy(scheme = testScheme, subjectPublicKey = subjectPublicKey)
