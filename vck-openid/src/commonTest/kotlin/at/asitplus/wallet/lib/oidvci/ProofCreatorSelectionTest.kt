package at.asitplus.wallet.lib.oidvci

import at.asitplus.KmmResult
import at.asitplus.openid.CredentialRequestProofContainer
import at.asitplus.openid.CredentialRequestProofSupported
import at.asitplus.openid.IssuerMetadata
import at.asitplus.openid.KeyAttestationRequired
import at.asitplus.openid.OpenIdConstants.ProofTypes
import at.asitplus.openid.SupportedCredentialFormat
import at.asitplus.openid.SupportedCredentialFormatSdJwt
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.sign.UnlockFailed
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.es256Key
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeSameInstanceAs

/**
 * The request carries exactly one proof type, any of the issuer's `proof_types_supported` (OpenID4VCI 1.0, 8.2), and
 * `proofs` "MUST be present" if the issuer lists proof types (8.2), but are not required otherwise (12.2.4).
 */
val ProofCreatorSelectionTest by matrixSuite {

    val metadata = IssuerMetadata(
        credentialIssuer = "https://issuer.example.com",
        credentialEndpointUrl = "https://issuer.example.com/credential",
        supportedCredentialConfigurations = mapOf(),
    )
    val bothProofTypes = SupportedCredentialFormatSdJwt(
        sdJwtVcType = "urn:example:credential",
        supportedProofTypes = mapOf(
            ProofTypes.JWT to CredentialRequestProofSupported(
                supportedSigningAlgorithms = listOf("ES256"), keyAttestationRequired = KeyAttestationRequired()
            ),
            ProofTypes.ATTESTATION to CredentialRequestProofSupported(
                supportedSigningAlgorithms = listOf("ES256"), keyAttestationRequired = KeyAttestationRequired()
            ),
        ),
    )

    // A JwtProofCreator without loadKeyAttestation can prove only for a proof type that requires no key attestation
    val jwtProofType = SupportedCredentialFormatSdJwt(
        sdJwtVcType = "urn:example:credential",
        supportedProofTypes = mapOf(
            ProofTypes.JWT to CredentialRequestProofSupported(supportedSigningAlgorithms = listOf("ES256")),
        ),
    )

    suspend fun proofOf(format: SupportedCredentialFormat, vararg creators: ProofCreator) =
        OpenId4VciClient(proofCreators = creators.toList())
            .createCredentialProof(metadata, format, "nonce")?.proofs

    test("the first proof created is used") {
        val proof = CredentialRequestProofContainer()
        val next = FakeProofCreator(KmmResult.success(CredentialRequestProofContainer()))

        proofOf(bothProofTypes, FakeProofCreator(KmmResult.success(proof)), next) shouldBeSameInstanceAs proof
        next.calls shouldBe 0
    }

    test("a creator implementing only invoke, as before createProof, proves an unknown key") {
        val proof = CredentialRequestProofContainer()

        FakeProofCreator(KmmResult.success(proof))
            .createProof(metadata.credentialIssuer, bothProofTypes, "nonce")
            .getOrThrow().shouldNotBeNull().apply {
                proofs shouldBeSameInstanceAs proof
                keys.shouldBeEmpty()
            }
    }

    test("a creator for another proof type leaves the proof to the next one") {
        val proof = CredentialRequestProofContainer()

        proofOf(
            bothProofTypes,
            FakeProofCreator(KmmResult.success(null)),
            FakeProofCreator(KmmResult.success(proof)),
        ) shouldBeSameInstanceAs proof
    }

    test("a failing creator leaves the proof to the next one") {
        val proof = CredentialRequestProofContainer()

        proofOf(
            bothProofTypes,
            FakeProofCreator(KmmResult.failure(IllegalStateException("no key attestation"))),
            FakeProofCreator(KmmResult.success(proof)),
        ) shouldBeSameInstanceAs proof
    }

    test("a creator failing as the user cancelled unlocking the key fails without asking the next one") {
        val cancelled = UnlockFailed("cancelled")
        val next = FakeProofCreator(KmmResult.success(CredentialRequestProofContainer()))

        shouldThrowAny {
            proofOf(
                bothProofTypes,
                FakeProofCreator(KmmResult.failure(IllegalStateException("signing failed", cancelled))),
                next,
            )
        } shouldBeSameInstanceAs cancelled
        next.calls shouldBe 0
    }

    test("a JWT proof without the key attestation the issuer requires leaves the proof to the next creator") {
        val proof = CredentialRequestProofContainer()

        proofOf(
            bothProofTypes,
            JwtProofCreator(EphemeralKeyWithoutCert(es256Key), "https://wallet.example.com"),
            FakeProofCreator(KmmResult.success(proof)),
        ) shouldBeSameInstanceAs proof
    }

    test("a JWT signed with an algorithm outside issuer metadata leaves the proof to the next creator") {
        val format = jwtProofType.copy(supportedProofTypes = mapOf(
            ProofTypes.JWT to CredentialRequestProofSupported(supportedSigningAlgorithms = listOf("ES384"))
        ))
        val nextProof = CredentialRequestProofContainer()

        val incompatible = JwtProofCreator(EphemeralKeyWithoutCert(es256Key), "https://wallet.example.com")
            .createProof(metadata.credentialIssuer, jwtProofType, "nonce")
            .getOrThrow().shouldNotBeNull()

        proofOf(format, FixedCreatedProofCreator(incompatible), FakeProofCreator(KmmResult.success(nextProof)))
            .shouldBeSameInstanceAs(nextProof)
    }

    test("an unparseable emitted proof leaves selection to the next creator") {
        val valid = JwtProofCreator(EphemeralKeyWithoutCert(es256Key), "https://wallet.example.com")
            .createProof(metadata.credentialIssuer, jwtProofType, "nonce")
            .getOrThrow().shouldNotBeNull()
        val compactParts = valid.proofs.jwt!!.single().toString().split('.')
        val malformedJwt = JwsCompact.Raw("${compactParts[0]}.bm90LWpzb24.${compactParts[2]}")
        val malformedProof = valid.copy(proofs = valid.proofs.copy(jwt = setOf(malformedJwt)))
        val nextProof = CredentialRequestProofContainer()

        proofOf(jwtProofType, FixedCreatedProofCreator(malformedProof), FakeProofCreator(KmmResult.success(nextProof)))
            .shouldBeSameInstanceAs(nextProof)
    }

    test("a custom proof creator cannot bypass missing algorithm metadata") {
        val valid = JwtProofCreator(EphemeralKeyWithoutCert(es256Key), "https://wallet.example.com")
            .createProof(metadata.credentialIssuer, jwtProofType, "nonce")
            .getOrThrow().shouldNotBeNull()
        val format = jwtProofType.copy(supportedProofTypes = mapOf(
            ProofTypes.JWT to CredentialRequestProofSupported(supportedSigningAlgorithms = emptyList())
        ))
        val nextProof = CredentialRequestProofContainer()

        proofOf(format, FixedCreatedProofCreator(valid), FakeProofCreator(KmmResult.success(nextProof)))
            .shouldBeSameInstanceAs(nextProof)
    }

    test("fails with the first failure, the others suppressed, if no creator creates a proof") {
        val first = IllegalStateException("first")
        val second = IllegalStateException("second")

        shouldThrowAny {
            proofOf(
                bothProofTypes,
                FakeProofCreator(KmmResult.failure(first)),
                FakeProofCreator(KmmResult.success(null)),
                FakeProofCreator(KmmResult.failure(second)),
            )
        }.apply {
            this shouldBeSameInstanceAs first
            suppressedExceptions shouldContainExactly listOf(second)
        }
    }

    test("fails if no creator supports the proof types the issuer lists") {
        shouldThrow<IllegalArgumentException> {
            proofOf(bothProofTypes, FakeProofCreator(KmmResult.success(null)))
        }
    }

    test("sends no proof if the issuer lists no proof types") {
        val creator = FakeProofCreator(KmmResult.success(null))

        proofOf(bothProofTypes.copy(supportedProofTypes = null), creator).shouldBeNull()
        proofOf(bothProofTypes.copy(supportedProofTypes = emptyMap()), creator).shouldBeNull()
    }
}

private class FakeProofCreator(private val result: KmmResult<CredentialRequestProofContainer?>) : ProofCreator {
    var calls = 0
        private set

    override suspend fun invoke(
        credentialIssuer: String,
        credentialFormat: SupportedCredentialFormat,
        clientNonce: String?,
    ): KmmResult<CredentialRequestProofContainer?> = result.also { calls++ }
}

private class FixedCreatedProofCreator(private val createdProof: CreatedProof) : ProofCreator {
    override suspend fun invoke(
        credentialIssuer: String,
        credentialFormat: SupportedCredentialFormat,
        clientNonce: String?,
    ): KmmResult<CredentialRequestProofContainer?> = KmmResult.success(createdProof.proofs)

    override suspend fun createProof(
        credentialIssuer: String,
        credentialFormat: SupportedCredentialFormat,
        clientNonce: String?,
    ): KmmResult<CreatedProof?> = KmmResult.success(createdProof)
}
