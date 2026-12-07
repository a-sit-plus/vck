package at.asitplus.wallet.lib

import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.iso.CoseHeaderMdoc
import at.asitplus.iso.Document
import at.asitplus.iso.SessionTranscript
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.agree.KeyAgreementPrivateValue
import at.asitplus.signum.indispensable.agree.keyAgreement
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseMac0
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.kdf.HKDF
import at.asitplus.signum.indispensable.kdf.deriveKey
import at.asitplus.signum.indispensable.mac.HMAC
import at.asitplus.signum.indispensable.mac.mac
import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.wallet.lib.cbor.CoseHeaderLabels
import kotlinx.serialization.encodeToByteArray

/**
 * Verifies the [deviceMac] of this document, i.e. mdoc MAC authentication acc. to ISO/IEC 18013-5:2021, 9.1.3.5, as the
 * mdoc reader: `EMacKey` is derived with HKDF-SHA-256 from the ECDH shared secret of the reader's ephemeral private key
 * [eReaderKey] and the [deviceKey] the MSO binds, with `SHA-256(SessionTranscriptBytes)` as salt, and `"EMacKey"` as
 * info. The `COSE_Mac0` has to authenticate the detached `DeviceAuthenticationBytes` with HMAC 256/256.
 */
internal suspend fun Document.verifyDeviceMac(
    deviceMac: CoseMac0<CoseHeaderMdoc, ByteArray>,
    deviceKey: PublicKey,
    eReaderKey: KeyAgreementPrivateValue.ECDH,
    sessionTranscript: SessionTranscript,
): KmmResult<Unit> = catching {
    require(CoseHeaderLabels.ALGORITHM !in deviceMac.unprotectedLabels) { "deviceMac has an unprotected algorithm" }
    require(deviceMac.header.algorithm == CoseAlgorithm.MAC.HS256) {
        "deviceMac has to use HMAC 256/256, not ${deviceMac.header.algorithm}"
    }
    require(deviceMac.isDetached) { "deviceMac has to authenticate the detached DeviceAuthenticationBytes" }
    // EC only by design: the MAC key is agreed with ECDH, a device key of another type, e.g. ML-DSA, can only sign
    require(deviceKey is EcdsaPublicKey) { "MAC authentication requires an EC device key, not $deviceKey" }
    val readerCurve = eReaderKey.publicValue.asPublicKey().curve
    require(readerCurve == deviceKey.curve) {
        "The device key on ${deviceKey.curve} does not match the reader's ephemeral key on $readerCurve"
    }
    val sharedSecret = eReaderKey.keyAgreement(deviceKey)
    val eMacKey = HKDF.SHA256(info = "EMacKey".encodeToByteArray())
        .deriveKey(
            salt = Digest.SHA256.digest(sessionTranscript.sessionTranscriptBytes()),
            ikm = sharedSecret,
            derivedKeyLength = 256.bit,
        )
    val macInput = deviceMac.macInput(detachedPayload = deviceAuthenticationBytes(sessionTranscript))
    val expectedTag = HMAC.SHA256.mac(eMacKey, macInput)
    require(expectedTag.contentEqualsConstantTime(deviceMac.tag)) { "deviceMac does not match" }
}

/** `SessionTranscriptBytes`, i.e. the encoded [SessionTranscript] wrapped in CBOR tag 24 (ISO/IEC 18013-5:2021, 9.1.5.1). */
internal fun SessionTranscript.sessionTranscriptBytes(): ByteArray =
    CborRaw.deserialize(coseCompliantSerializer.encodeToByteArray(this)).embedded().encoded

private fun ByteArray.contentEqualsConstantTime(other: ByteArray): Boolean {
    if (size != other.size) return false
    var difference = 0
    for (i in indices) difference = difference or (this[i].toInt() xor other[i].toInt())
    return difference == 0
}
