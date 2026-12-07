package at.asitplus.wallet.lib.jws

import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.JwsHeader
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import kotlinx.serialization.json.jsonObject
import kotlin.random.Random

/**
 * The use-case headers of `at.asitplus.wallet.lib.jws`: what their factories put into which member, and the wire names
 * of their extension members.
 */
val JwsHeaderFactoryTest by matrixSuite {

    /** The EC public key of RFC 7517, Appendix A.1. */
    val jsonWebKey = joseCompliantSerializer.decodeFromString<JsonWebKey>(
        """{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",""" +
                """"y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}"""
    )
    /** A compact JWS, `{"alg":"ES256"}` over `{}`, whose signature is not checked here. */
    val attestation = JwsCompact.Raw("eyJhbGciOiJFUzI1NiJ9.e30.c2lnbmF0dXJl")
    val algorithm = JwsAlgorithm.Signature.ES256

    val factories: Map<String, JwsHeaderFactory<*>> = mapOf(
        "JwsHeaderRfc7515" to JwsHeaderRfc7515,
        "JwsHeaderOpenId4VciProof" to JwsHeaderOpenId4VciProof,
        "JwsHeaderOpenId4VpRequest" to JwsHeaderOpenId4VpRequest,
        "JwsHeaderSdJwtVc" to JwsHeaderSdJwtVc,
    )

    factories.forEach { (name, factory) ->
        "$name references a key by its JWK in jwk" {
            val header: JwsHeader = factory.create(algorithm, "test+jwt", JwsKeyReference.Jwk(jsonWebKey))

            header.apply {
                this.algorithm shouldBe algorithm
                type shouldBe "test+jwt"
                this.jsonWebKey shouldBe jsonWebKey
                keyId.shouldBeNull()
                certificateChain.shouldBeNull()
            }
        }

        "$name references a key by its key ID in kid and its key set in jku" {
            val header: JwsHeader = factory.create(
                algorithm, null, JwsKeyReference.KeyId("key-1", "https://example.com/jwks.json")
            )

            header.apply {
                keyId shouldBe "key-1"
                jsonWebKeySetUrl shouldBe "https://example.com/jwks.json"
                this.jsonWebKey.shouldBeNull()
            }
        }

        "$name references no key" {
            val header: JwsHeader = factory.create(algorithm, null, JwsKeyReference.None)

            header.apply {
                keyId.shouldBeNull()
                this.jsonWebKey.shouldBeNull()
                certificateChain.shouldBeNull()
                jsonWebKeySetUrl.shouldBeNull()
            }
        }
    }

    "JwsHeaderOpenId4VpRequest carries a verifier attestation in jwt, with the attested key in jwk" {
        val key = JwsKeyReference.VerifierAttestation(attestation, jsonWebKey)

        val header = JwsHeaderOpenId4VpRequest.create(algorithm, null, key)

        header.verifierAttestation shouldBe attestation
        header.jsonWebKey shouldBe jsonWebKey
    }

    factories.filterKeys { it != "JwsHeaderOpenId4VpRequest" }.forEach { (name, factory) ->
        "$name refuses a verifier attestation" {
            val key = JwsKeyReference.VerifierAttestation(attestation, jsonWebKey)

            shouldThrow<IllegalArgumentException> { factory.create(algorithm, null, key) }
        }
    }

    "JwsHeaderOpenId4VciProof writes the key attestation as key_attestation" {
        val header = JwsHeaderOpenId4VciProof(algorithm = algorithm, keyAttestation = attestation)

        val json = joseCompliantSerializer.encodeToString(JwsHeaderOpenId4VciProof.headerSerializer, header)

        joseCompliantSerializer.parseToJsonElement(json).jsonObject.keys shouldBe setOf("alg", "key_attestation")
        joseCompliantSerializer.decodeFromString(JwsHeaderOpenId4VciProof.headerSerializer, json) shouldBe header
    }

    "JwsHeaderOpenId4VpRequest writes the verifier attestation as jwt" {
        val header = JwsHeaderOpenId4VpRequest(algorithm = algorithm, verifierAttestation = attestation)

        val json = joseCompliantSerializer.encodeToString(JwsHeaderOpenId4VpRequest.headerSerializer, header)

        joseCompliantSerializer.parseToJsonElement(json).jsonObject.keys shouldBe setOf("alg", "jwt")
        joseCompliantSerializer.decodeFromString(JwsHeaderOpenId4VpRequest.headerSerializer, json) shouldBe header
    }

    "JwsHeaderSdJwtVc writes the type metadata as vctm" {
        val header = JwsHeaderSdJwtVc(algorithm = algorithm, vcTypeMetadata = setOf("eyJ2Y3QiOiJ0ZXN0In0"))

        val json = joseCompliantSerializer.encodeToString(JwsHeaderSdJwtVc.headerSerializer, header)

        joseCompliantSerializer.parseToJsonElement(json).jsonObject.keys shouldBe setOf("alg", "vctm")
        joseCompliantSerializer.decodeFromString(JwsHeaderSdJwtVc.headerSerializer, json) shouldBe header
    }

    "headers compare their certificate thumbprints by content" {
        val thumbprint = Random.nextBytes(32)
        val header = JwsHeaderRfc7515(algorithm = algorithm, certificateSha256Thumbprint = thumbprint)

        val copy = header.copy(certificateSha256Thumbprint = thumbprint.copyOf())

        copy shouldBe header
        copy.hashCode() shouldBe header.hashCode()
    }
}
