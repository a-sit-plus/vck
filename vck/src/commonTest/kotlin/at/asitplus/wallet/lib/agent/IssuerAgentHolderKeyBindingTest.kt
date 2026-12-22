package at.asitplus.wallet.lib.agent

import at.asitplus.iso.KeyAuthorization
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.ISO_MDOC
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.PLAIN_JWT
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.SD_JWT
import at.asitplus.wallet.lib.data.CredentialRepresentation
import at.asitplus.wallet.lib.data.IsoMdocCredentialScheme
import at.asitplus.wallet.lib.data.SdJwtCredentialScheme
import at.asitplus.wallet.lib.data.VcJwtCredentialScheme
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
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject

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

        "SD-JWT VC" {
            val issuance = issuance()
            val credential = sdJwtVc(TestScheme(binding), issuance.holderKey.publicKey.takeIf { hasKey })

            val result = issuance.issuer.issueCredential(credential)

            result.isSuccess shouldBe isIssued
            result.getOrNull()?.shouldBeInstanceOf<Issuer.IssuedCredential.VcSdJwt>()?.apply {
                (subjectPublicKey != null) shouldBe hasKey
                signedSdJwtVc.jws.getPayload<JsonObject>().keys.apply {
                    contains("cnf") shouldBe hasKey
                    contains("sub") shouldBe hasKey
                }
            }
        }

        "W3C VC" {
            val issuance = issuance()
            val credential = vcJwt(TestScheme(binding), issuance.holderKey.publicKey.takeIf { hasKey })

            val result = issuance.issuer.issueCredential(credential)

            result.isSuccess shouldBe isIssued
            result.getOrNull()?.shouldBeInstanceOf<Issuer.IssuedCredential.VcJwt>()?.apply {
                (subjectPublicKey != null) shouldBe hasKey
                signedVcJws.payload.isHolderBound() shouldBe hasKey
                JwsCompact.Raw(signedVcJws.toString()).getPayload<JsonObject>().keys.contains("sub") shouldBe hasKey
            }
        }
    }

    listOf(ISO_MDOC, SD_JWT, PLAIN_JWT).asData(
        nameFn = { "$it without a holder key is accepted only if no holder key is required" }
    ) test { representation ->
        val issuance = issuance()
        val unbound = TestScheme(HolderKeyBinding.NONE)
        val credential = when (representation) {
            ISO_MDOC -> mdoc(unbound, null)
            SD_JWT -> sdJwtVc(unbound, null)
            PLAIN_JWT -> vcJwt(unbound, null)
        }
        val issued = issuance.issuer.issueCredential(credential).getOrThrow()

        val decisions = listOf(HolderBindingPolicy.RequireNoKey, HolderBindingPolicy.RequireExpectedKey).map {
            issuance.validator()
                .validate(issued.input(), strictPolicy.copy(holderBinding = it), issuance.context())
                .report.decision
        }

        decisions shouldBe listOf(ACCEPTED, REJECTED)
    }

    "a W3C VC without a holder key must not have a did:key as subject" {
        val issuance = issuance()
        val holderKey = issuance.holderKey.publicKey
        val credential = vcJwt(TestScheme(HolderKeyBinding.OPTIONAL), holderKey).copy(subjectPublicKey = null)

        val result = issuance.issuer.issueCredential(credential)

        result.exceptionOrNull().shouldBeInstanceOf<IllegalArgumentException>()
    }

    "an SD-JWT VC without a holder key must not have a cnf claim" {
        val credential = sdJwtVc(TestScheme(HolderKeyBinding.NONE), null)
            .copy(claims = listOf(ClaimToBeIssued("cnf", "key")))

        val result = issuance().issuer.issueCredential(credential)

        result.exceptionOrNull().shouldBeInstanceOf<IllegalArgumentException>()
    }

    "an SD-JWT VC without a holder key may have a nested claim named cnf" {
        val credential = sdJwtVc(TestScheme(HolderKeyBinding.NONE), null)
            .copy(claims = listOf(ClaimToBeIssued("nested", listOf(ClaimToBeIssued("cnf", "value")))))

        val result = issuance().issuer.issueCredential(credential)

        result.getOrThrow().shouldBeInstanceOf<Issuer.IssuedCredential.VcSdJwt>()
            .signedSdJwtVc.jws.getPayload<JsonObject>().keys.contains("cnf") shouldBe false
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
) : IsoMdocCredentialScheme, SdJwtCredentialScheme, VcJwtCredentialScheme {
    override val sdJwtType: String = scheme.sdJwtType
    override val vcType: String = scheme.vcType
    override val supportedRepresentations: Collection<CredentialRepresentation> = scheme.supportedRepresentations
    override val isoNamespace: String = scheme.isoNamespace
}

private suspend fun mdoc(testScheme: TestScheme, subjectPublicKey: PublicKey?) = DummyCredentialDataProvider
    .getCredential(EphemeralKeyWithoutCert().publicKey, scheme, ISO_MDOC).getOrThrow()
    .shouldBeInstanceOf<CredentialToBeIssued.Iso>()
    .copy(scheme = testScheme, subjectPublicKey = subjectPublicKey)

private suspend fun sdJwtVc(testScheme: TestScheme, subjectPublicKey: PublicKey?) = DummyCredentialDataProvider
    .getCredential(EphemeralKeyWithoutCert().publicKey, scheme, SD_JWT).getOrThrow()
    .shouldBeInstanceOf<CredentialToBeIssued.VcSd>()
    .copy(scheme = testScheme, subjectPublicKey = subjectPublicKey)

/** Without [subjectPublicKey], the `credentialSubject` has no `id`. */
private suspend fun vcJwt(testScheme: TestScheme, subjectPublicKey: PublicKey?) = DummyCredentialDataProvider
    .getCredential(subjectPublicKey ?: EphemeralKeyWithoutCert().publicKey, scheme, PLAIN_JWT).getOrThrow()
    .shouldBeInstanceOf<CredentialToBeIssued.VcJwt>()
    .let {
        it.copy(
            subject = if (subjectPublicKey != null) it.subject else JsonObject(it.subject.jsonObject - "id"),
            scheme = testScheme,
            subjectPublicKey = subjectPublicKey,
        )
    }
