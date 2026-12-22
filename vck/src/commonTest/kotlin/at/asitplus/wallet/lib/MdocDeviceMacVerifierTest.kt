package at.asitplus.wallet.lib

import at.asitplus.iso.CoseHeaderMdoc
import at.asitplus.iso.DeviceAuthentication
import at.asitplus.iso.DeviceResponse
import at.asitplus.iso.SessionTranscript
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.agree.KeyAgreementPrivateValue
import at.asitplus.signum.indispensable.agree.keyAgreement
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseMacCreator
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.kdf.HKDF
import at.asitplus.signum.indispensable.kdf.deriveKey
import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.signum.indispensable.sign.EcdsaPrivateKey
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.supreme.agree.Ephemeral
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.cbor.CoseHeaderLabels
import at.asitplus.wallet.lib.cbor.iso18013AnnexDDeviceResponse
import at.asitplus.wallet.lib.iso.iso18013AnnexDDeviceAuthenticationBytes
import com.ionspin.kotlin.bignum.integer.BigInteger
import com.ionspin.kotlin.bignum.integer.Sign
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.matthewnelson.encoding.base16.Base16
import io.matthewnelson.encoding.core.Decoder.Companion.decodeToByteArray
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.decodeFromByteArray
import kotlin.random.Random

/** The ephemeral reader key of ISO/IEC 18013-5:2021(E), D.5.1. */
private fun iso18013AnnexDEReaderKey(): KeyAgreementPrivateValue.ECDH = EcdsaPrivateKey.WithPublicKey(
    privateKey = BigInteger.fromByteArray(
        "de3b4b9e5f72dd9b58406ae3091434da48a6f9fd010d88fcb0958e2cebec947c".decodeToByteArray(Base16),
        Sign.POSITIVE
    ),
    curve = ECCurve.SECP_256_R_1,
)

/** `EMacKey` as the reader derives it, see [verifyDeviceMac]. */
private suspend fun eMacKey(
    eReaderKey: KeyAgreementPrivateValue.ECDH,
    deviceKey: EcdsaPublicKey,
    sessionTranscript: SessionTranscript,
): ByteArray = HKDF.SHA256(info = "EMacKey".encodeToByteArray()).deriveKey(
    salt = Digest.SHA256.digest(sessionTranscript.sessionTranscriptBytes()),
    ikm = eReaderKey.keyAgreement(deviceKey),
    derivedKeyLength = 256.bit,
)

val MdocDeviceMacVerifierTest by matrixSuite {

    val document = coseCompliantSerializer.decodeFromByteArray<DeviceResponse>(
        iso18013AnnexDDeviceResponse.decodeToByteArray(Base16(true))
    ).documents.shouldNotBeNull().single()
    val deviceMac = document.deviceSigned.shouldNotBeNull().deviceAuth.deviceMac.shouldNotBeNull()
    val deviceKey = document.issuerSigned.issuerAuth.payload.shouldNotBeNull()
        .deviceKeyInfo.shouldNotBeNull().deviceKey.toPublicKey()
    val deviceAuthenticationBytes = iso18013AnnexDDeviceAuthenticationBytes.decodeToByteArray(Base16)
    val sessionTranscript = coseCompliantSerializer.decodeFromByteArray<DeviceAuthentication>(
        coseCompliantSerializer.decodeFromByteArray<ByteArray>(deviceAuthenticationBytes.drop(2).toByteArray())
    ).sessionTranscript

    "DeviceAuthenticationBytes of ISO 18013-5 D.5.3 are those of the decoded session transcript" {
        document.deviceAuthenticationBytes(sessionTranscript) shouldBe deviceAuthenticationBytes
    }

    "device MAC of ISO 18013-5 D.5.3 verifies with the ephemeral reader key" {
        document.verifyDeviceMac(deviceMac, deviceKey, iso18013AnnexDEReaderKey(), sessionTranscript)
            .getOrThrow()
    }

    "device MAC fails with another ephemeral reader key" {
        val otherKey = KeyAgreementPrivateValue.ECDH.Ephemeral()

        document.verifyDeviceMac(deviceMac, deviceKey, otherKey, sessionTranscript)
            .isFailure shouldBe true
    }

    "device MAC fails over another session transcript" {
        val otherTranscript = SessionTranscript.Qr(Random.nextBytes(32), Random.nextBytes(32))

        document.verifyDeviceMac(deviceMac, deviceKey, iso18013AnnexDEReaderKey(), otherTranscript)
            .isFailure shouldBe true
    }

    "device MAC is rejected for an ML-DSA device key, which can only sign, not agree on a MAC key" {
        val mlDsaDeviceKey = EphemeralKeyWithoutCert(configure = {
            mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_65 }
        }).publicKey

        val result = document.verifyDeviceMac(deviceMac, mlDsaDeviceKey, iso18013AnnexDEReaderKey(), sessionTranscript)

        result.exceptionOrNull().shouldNotBeNull().message.shouldNotBeNull() shouldContain "requires an EC device key"
    }

    "device MAC fails with a reader key on another curve" {
        val otherKey = KeyAgreementPrivateValue.ECDH.Ephemeral(ECCurve.SECP_384_R_1)

        document.verifyDeviceMac(deviceMac, deviceKey, otherKey, sessionTranscript)
            .isFailure shouldBe true
    }

    "device MAC created with the derived EMacKey and a protected algorithm verifies" {
        val eMacKey = eMacKey(iso18013AnnexDEReaderKey(), deviceKey as EcdsaPublicKey, sessionTranscript)
        val protectedAlgorithm = CoseMacCreator(CoseAlgorithm.MAC.HS256, eMacKey).mac0(
            header = CoseHeaderMdoc(algorithm = CoseAlgorithm.MAC.HS256),
            payload = document.deviceAuthenticationBytes(sessionTranscript),
            payloadSerializer = ByteArraySerializer(),
            headerSerializer = CoseHeaderMdoc.serializer(),
            detached = true,
        )

        document.verifyDeviceMac(protectedAlgorithm, deviceKey, iso18013AnnexDEReaderKey(), sessionTranscript)
            .isSuccess shouldBe true
    }

    "device MAC with an unprotected algorithm is rejected, although its tag is valid" {
        val eMacKey = eMacKey(iso18013AnnexDEReaderKey(), deviceKey as EcdsaPublicKey, sessionTranscript)
        // VC-K's MacCoseDetached can't create this, Signum's CoseMacCreator can
        val unprotectedAlgorithm = CoseMacCreator(CoseAlgorithm.MAC.HS256, eMacKey).mac0(
            header = CoseHeaderMdoc(algorithm = CoseAlgorithm.MAC.HS256),
            payload = document.deviceAuthenticationBytes(sessionTranscript),
            payloadSerializer = ByteArraySerializer(),
            headerSerializer = CoseHeaderMdoc.serializer(),
            unprotectedLabels = setOf(CoseHeaderLabels.ALGORITHM),
            detached = true,
        )

        document.verifyDeviceMac(unprotectedAlgorithm, deviceKey, iso18013AnnexDEReaderKey(), sessionTranscript)
            .apply {
                isFailure shouldBe true
                exceptionOrNull().shouldNotBeNull().message.shouldNotBeNull() shouldContain "unprotected algorithm"
            }
    }
}
