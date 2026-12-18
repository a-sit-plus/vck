package at.asitplus.wallet.lib.jws

import at.asitplus.signum.HazardousMaterials
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.dsl.rsa
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.digest.WellKnownDigest
import at.asitplus.signum.indispensable.io.Base64UrlStrict
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.josef.joseBytes
import at.asitplus.signum.indispensable.josef.jsonWebKey
import at.asitplus.signum.indispensable.josef.toJwsAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaPublicKey
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.toJcaPublicKey
import at.asitplus.signum.supreme.hazmat.jcaPrivateKey
import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import com.benasher44.uuid.uuid4
import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSObject
import com.nimbusds.jose.JWSSigner
import com.nimbusds.jose.JWSVerifier
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.crypto.ECDSAVerifier
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jose.jwk.JWK
import io.kotest.assertions.withClue
import io.kotest.engine.runBlocking
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonPrimitive
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.RSAPrivateKey

/**
 * An algorithm under test and how to create a key for it. nimbus-jose-jwt checks the signatures as well if
 * [crossChecked].
 */
private class Configuration(
    val name: String,
    val crossChecked: Boolean,
    val createSigner: suspend () -> Signer,
)

private fun ecdsa(name: String, curve: ECCurve) =
    Configuration("$name, $curve", crossChecked = true) {
        Signer.Ephemeral { ec { this.curve = curve } }
    }

private fun rsa(name: String, algorithm: RsaAlgorithm, bits: Int) =
    Configuration("$name, $bits bits", crossChecked = true) {
        Signer.Ephemeral {
            rsa {
                this.bits = bits
                digest = algorithm.digest as WellKnownDigest
                padding = algorithm.parameters.type
            }
        }
    }

private fun mlDsa(name: String, parameterSet: MlDsaParameterSet) =
    Configuration("$name (no cross-check: nimbus-jose-jwt 9.31 has no ML-DSA)", crossChecked = false) {
        Signer.Ephemeral { mlDsa { this.parameterSet = parameterSet } }
    }

val JwsServiceJvmTest by matrixSuite {

    listOf(
        ecdsa("ES256", ECCurve.SECP_256_R_1),
        ecdsa("ES384", ECCurve.SECP_384_R_1),
        ecdsa("ES512", ECCurve.SECP_521_R_1),
        // JOSE does not allow key sizes < 2048
        rsa("RS256", SignatureAlgorithm.RSAwithSHA256andPKCS1Padding, 2048),
        rsa("PS256", SignatureAlgorithm.RSAwithSHA256andPSSPadding, 2048),
        rsa("RS384", SignatureAlgorithm.RSAwithSHA384andPKCS1Padding, 3072),
        rsa("PS384", SignatureAlgorithm.RSAwithSHA384andPSSPadding, 3072),
        rsa("RS512", SignatureAlgorithm.RSAwithSHA512andPKCS1Padding, 4096),
        rsa("PS512", SignatureAlgorithm.RSAwithSHA512andPSSPadding, 4096),
        mlDsa("ML-DSA-65", MlDsaParameterSet.ML_DSA_65),
        mlDsa("ML-DSA-87", MlDsaParameterSet.ML_DSA_87),
    ).asData(nameFn = { it.name }) - { configuration ->

        fixture {
            // An ephemeral signer signs with one algorithm, so it is created for the one under test
            val key = runBlocking { configuration.createSigner() }
            object {
                val signer = key
                val signJwt = SignJwt<JsonPrimitive>(EphemeralKeyWithoutCert(key), JwsHeaderCertOrJwk())
                val verifyJwsObject = VerifyJwsObject()
                val payload = JsonPrimitive(uuid4().toString())
            }
        } - {

            "Signed object from int. library can be verified with int. library" {
                val signed = it.signJwt(JwsContentTypeConstants.JWT, it.payload, JsonPrimitive.serializer())
                    .getOrThrow()

                val verified = it.verifyJwsObject(signed)

                withClue("Signature: ${signed.raw.plainSignature.encodeToString(Base64UrlStrict)}") {
                    verified.getOrThrow()
                }
            }

            if (configuration.crossChecked) {
                "Signed object from ext. library can be verified with int. library" {
                    val publicKey = it.signer.publicKey
                    val extLibHeader = JWSHeader.Builder(JWSAlgorithm(it.signer.signatureAlgorithm.jwsIdentifier()))
                        .type(JOSEObjectType("JWT"))
                        .jwk(JWK.parse(joseCompliantSerializer.encodeToString(publicKey.jsonWebKey)))
                        .build()
                    val extLibObject = JWSObject(extLibHeader, Payload(it.payload.content))
                        .apply { sign(nimbusSigner(it.signer)) }

                    val parsed = JwsCompact<JwsHeaderRfc7515, JsonElement>(extLibObject.serialize())
                    val verified = it.verifyJwsObject(parsed)

                    extLibObject.verify(nimbusVerifier(publicKey)) shouldBe true
                    parsed.payload.jsonPrimitive.content shouldBe it.payload.content
                    val parsedSig = parsed.signature.joseBytes.encodeToString(Base64UrlStrict)
                    withClue("Signatures should match\nOurs:\n$parsedSig\nTheirs:\n${extLibObject.signature}") {
                        parsedSig shouldBe extLibObject.signature.toString()
                    }
                    withClue("Signature: $parsedSig") {
                        verified.getOrThrow()
                    }
                }

                "Signed object from int. library can be verified with ext. library" {
                    val signed = it.signJwt(JwsContentTypeConstants.JWT, it.payload, JsonPrimitive.serializer())
                        .getOrThrow()

                    val parsed = JWSObject.parse(signed.toString()).shouldNotBeNull()
                    val verified = parsed.verify(nimbusVerifier(it.signer.publicKey))

                    parsed.payload.toBytes().decodeToString() shouldBe "\"${it.payload.content}\""
                    withClue("Signature: ${parsed.signature}") {
                        verified shouldBe true
                    }
                }
            }
        }
    }
}

private fun SignatureAlgorithm.jwsIdentifier() = toJwsAlgorithm().identifier

@OptIn(HazardousMaterials::class)
private fun nimbusSigner(signer: Signer): JWSSigner = when (val privateKey = signer.jcaPrivateKey) {
    is ECPrivateKey -> ECDSASigner(privateKey)
    is RSAPrivateKey -> RSASSASigner(privateKey)
    else -> throw IllegalArgumentException("nimbus-jose-jwt can't sign with $privateKey")
}

private fun nimbusVerifier(publicKey: PublicKey): JWSVerifier = when (publicKey) {
    is EcdsaPublicKey -> ECDSAVerifier(publicKey.toJcaPublicKey())
    is RsaPublicKey -> RSASSAVerifier(publicKey.toJcaPublicKey())
    else -> throw IllegalArgumentException("nimbus-jose-jwt can't verify with $publicKey")
}
