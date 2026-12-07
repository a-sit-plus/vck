package at.asitplus.wallet.lib.cbor

import at.asitplus.iso.CoseHeaderLegacy
import at.asitplus.signum.HazardousMaterials
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.coseBytes
import at.asitplus.signum.indispensable.cosef.coseKey
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.toJcaPublicKey
import at.asitplus.signum.supreme.hazmat.jcaPrivateKey
import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import com.authlete.cbor.CBORByteArray
import com.authlete.cbor.CBORDecoder
import com.authlete.cbor.CBORItem
import com.authlete.cbor.CBORTaggedItem
import com.authlete.cose.COSEProtectedHeaderBuilder
import com.authlete.cose.COSESign1
import com.authlete.cose.COSESign1Builder
import com.authlete.cose.COSESigner
import com.authlete.cose.COSEVerifier
import com.authlete.cose.SigStructureBuilder
import com.authlete.cose.constants.COSEAlgorithms
import com.benasher44.uuid.uuid4
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.assertions.withClue
import io.kotest.engine.runBlocking
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.matthewnelson.encoding.base16.Base16
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.builtins.ByteArraySerializer
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey

/**
 * An algorithm under test, how to create a key for it, and its identifier in authlete-cbor. authlete-cbor checks the
 * signatures as well if it has an [extLibAlgorithm].
 */
private class Configuration(
    val name: String,
    val extLibAlgorithm: Int?,
    val createSigner: suspend () -> Signer,
)

private fun ecdsa(name: String, curve: ECCurve, extLibAlgorithm: Int) =
    Configuration(name, extLibAlgorithm) { Signer.Ephemeral { ec { this.curve = curve } } }

private fun mlDsa(name: String, parameterSet: MlDsaParameterSet) =
    Configuration("$name (no cross-check: authlete-cbor 1.21 has no ML-DSA)", extLibAlgorithm = null) {
        Signer.Ephemeral { mlDsa { this.parameterSet = parameterSet } }
    }

val CoseServiceJvmTest by matrixSuite {

    listOf(
        ecdsa("ES256", ECCurve.SECP_256_R_1, COSEAlgorithms.ES256),
        ecdsa("ES384", ECCurve.SECP_384_R_1, COSEAlgorithms.ES384),
        ecdsa("ES512", ECCurve.SECP_521_R_1, COSEAlgorithms.ES512),
        mlDsa("ML-DSA-65", MlDsaParameterSet.ML_DSA_65),
        mlDsa("ML-DSA-87", MlDsaParameterSet.ML_DSA_87),
    ).asData(nameFn = { it.name }) - { configuration ->
        val randomPayload = uuid4().toString()

        fixture {
            val signer = runBlocking { configuration.createSigner() }
            object {
                val keyMaterial = EphemeralKeyWithoutCert(signer)
                val signCose = SignCose<ByteArray>(keyMaterial)
                val coseAlgorithm = runBlocking { LegacyCoseHeaderAlgorithmExtractor(keyMaterial) }
                val verifierCoseService = VerifyCoseSignatureWithKey<ByteArray>()
                val coseKey = signer.publicKey.coseKey

                val extLibVerifier by lazy { COSEVerifier(signer.publicKey.toJcaPublicKey() as ECPublicKey) }

                @OptIn(HazardousMaterials::class)
                val extLibSigner by lazy { COSESigner(signer.jcaPrivateKey as ECPrivateKey) }
            }
        } - {
            "Signed object from int. library can be verified with int. library" {
                val signed = it.signCose(
                    header = null,
                    unprotectedLabels = setOf(),
                    payload = randomPayload.encodeToByteArray(),
                    serializer = ByteArraySerializer()
                ).getOrThrow()

                withClue("Signature: ${signed.signatureHex()}") {
                    it.verifierCoseService(
                        signed,
                        it.keyMaterial.publicKey.coseKey,
                        byteArrayOf(),
                        null
                    ).isSuccess shouldBe true
                }
            }

            val extLibAlgorithm = configuration.extLibAlgorithm
            if (extLibAlgorithm != null) {
                "Signed object from ext. library can be verified with int. library" {
                    val extLibProtectedHeader = COSEProtectedHeaderBuilder().alg(extLibAlgorithm).build()
                    val extLibSigStructure = SigStructureBuilder().signature1()
                        .bodyAttributes(extLibProtectedHeader)
                        .payload(randomPayload)
                        .build()
                    val extLibSignature = it.extLibSigner.sign(extLibSigStructure, extLibAlgorithm)
                    val extLibCoseSign1 = COSESign1Builder()
                        .protectedHeader(extLibProtectedHeader)
                        .payload(randomPayload)
                        .signature(extLibSignature)
                        .build()
                    it.extLibVerifier.verify(extLibCoseSign1) shouldBe true

                    // Parsing to our structure verifying payload
                    val coseSigned = extLibCoseSign1.toCoseSigned().apply {
                        payload shouldBe randomPayload.encodeToByteArray()
                    }
                    val parsedSig = coseSigned.signatureHex()
                    val extLibSig = extLibSignature.encodeToString(Base16())

                    withClue("Signatures should match\nOurs:\n$parsedSig\nTheirs:\n$extLibSig") {
                        parsedSig shouldBe extLibSig
                    }

                    val signed = it.signCose(
                        header = CoseHeaderLegacy(algorithm = it.coseAlgorithm),
                        unprotectedLabels = setOf(),
                        payload = randomPayload.encodeToByteArray(),
                        serializer = ByteArraySerializer(),
                    ).getOrThrow()
                    val signedSerialized = signed.encodeToByteArray().encodeToString(Base16())
                    val extLibSerialized = extLibCoseSign1.encode().encodeToString(Base16())
                    signedSerialized.length shouldBe extLibSerialized.length

                    withClue("${configuration.name}: Signature: $parsedSig") {
                        it.verifierCoseService(coseSigned, it.coseKey, byteArrayOf(), null).isSuccess shouldBe true
                    }
                }

                "Signed object from int. library can be verified with ext. library" {
                    val coseSigned = it.signCose(
                        header = CoseHeaderLegacy(algorithm = it.coseAlgorithm),
                        unprotectedLabels = setOf(),
                        payload = randomPayload.encodeToByteArray(),
                        serializer = ByteArraySerializer(),
                    ).getOrThrow()

                    val parsed = coseSigned.toCborTaggedItem()
                        .shouldBeInstanceOf<CBORTaggedItem>()
                    val parsedCoseSign1 = parsed.tagContent
                        .shouldBeInstanceOf<COSESign1>()
                    val parsedPayload = parsedCoseSign1.payload
                        .shouldBeInstanceOf<CBORByteArray>()

                    parsedPayload.value shouldBe randomPayload.encodeToByteArray()
                    val parsedSignature = parsedCoseSign1.signature.value.encodeToString(Base16())
                    val signature = coseSigned.signatureHex()
                    parsedSignature shouldBe signature

                    val signatureInput = coseSigned.signatureInput().encodeToString(Base16())

                    val extLibSigInput = parsedCoseSign1.encodeToString()
                    withClue("Our input:\n$signatureInput\n Their input:\n$extLibSigInput") {
                        extLibSigInput shouldBe signatureInput
                    }

                    withClue("Signature: $parsedSignature") {
                        it.extLibVerifier.verify(parsedCoseSign1) shouldBe true
                    }
                }

                "Signed object from int. library with fully-specified alg cannot be verified with ext. library" {
                    val signCoseFullySpecified = SignCose<ByteArray>(
                        it.keyMaterial,
                        algorithmExtractor = FullySpecifiedCoseHeaderAlgorithmExtractor
                    )
                    val coseSigned = signCoseFullySpecified(
                        header = CoseHeaderLegacy(algorithm = it.coseAlgorithm),
                        unprotectedLabels = setOf(),
                        payload = randomPayload.encodeToByteArray(),
                        serializer = ByteArraySerializer(),
                    ).getOrThrow()

                    val parsed = coseSigned.toCborTaggedItem()
                        .shouldBeInstanceOf<CBORTaggedItem>()
                    val parsedCoseSign1 = parsed.tagContent
                        .shouldBeInstanceOf<COSESign1>()

                    // Ext. library can not parse fully-specified COSE algorithms
                    shouldThrowAny {
                        it.extLibVerifier.verify(parsedCoseSign1) shouldBe true
                    }
                }
            }
        }
    }
}

/** The signature, decoded for the algorithm of the message and encoded for COSE again. */
private fun CoseSign1<CoseHeaderLegacy, ByteArray>.signatureHex(): String =
    signature.coseBytes.encodeToString(Base16())

private fun COSESign1.toCoseSigned(): CoseSign1<CoseHeaderLegacy, ByteArray> =
    CoseSign1<CoseHeaderLegacy, ByteArray>(this.encode())

private fun COSESign1.encodeToString(): String =
    SigStructureBuilder().sign1(this).build().encode().encodeToString(Base16())

private fun CoseSign1<CoseHeaderLegacy, ByteArray>.toCborTaggedItem(): CBORItem? =
    CBORDecoder(byteArrayOf(0xD2.toByte()) + encodeToByteArray()).next()
