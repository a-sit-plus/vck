package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.CoseHeader
import at.asitplus.signum.indispensable.cosef.CoseMac0
import at.asitplus.signum.indispensable.cosef.CoseMac0Serializer
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.CoseSign1Serializer
import at.asitplus.signum.indispensable.cosef.typed
import at.asitplus.signum.indispensable.io.Base64Strict
import io.matthewnelson.encoding.base64.Base64
import io.matthewnelson.encoding.core.Decoder.Companion.decodeToByteArray
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.KSerializer
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.JsonDecoder
import kotlinx.serialization.json.JsonEncoder

/**
 * Serializes a [CoseSign1] as the COSE message in CBOR, and as the Base64 string of its CBOR encoding in JSON.
 *
 * Signum's own serializer has no JSON form. The JSON form is the one Signum 3 wrote for `CoseSigned`, so that
 * credentials stored by earlier versions of VC-K (e.g. [IssuerSigned.issuerAuth] in a stored ISO credential) stay
 * readable.
 */
open class CoseSign1JsonCompatibleSerializer<H : CoseHeader, P>(
    private val headerSerializer: KSerializer<H>,
    private val payloadSerializer: KSerializer<P>,
) : KSerializer<CoseSign1<H, P>> {
    private val cbor = CoseSign1Serializer(headerSerializer, payloadSerializer)

    override val descriptor: SerialDescriptor = cbor.descriptor

    override fun serialize(encoder: Encoder, value: CoseSign1<H, P>) {
        if (encoder is JsonEncoder) encoder.encodeString(value.encodeToByteArray().encodeToString(Base64Strict))
        else encoder.encodeSerializableValue(cbor, value)
    }

    override fun deserialize(decoder: Decoder): CoseSign1<H, P> =
        if (decoder is JsonDecoder) CoseSign1.Raw(decoder.decodeString().decodeToByteArray(Base64()))
            .typed(payloadSerializer, headerSerializer)
        else decoder.decodeSerializableValue(cbor)
}

/**
 * Serializes a [CoseMac0] as the COSE message in CBOR, and as the Base64 string of its CBOR encoding in JSON, like
 * [CoseSign1JsonCompatibleSerializer].
 */
open class CoseMac0JsonCompatibleSerializer<H : CoseHeader, P>(
    private val headerSerializer: KSerializer<H>,
    private val payloadSerializer: KSerializer<P>,
) : KSerializer<CoseMac0<H, P>> {
    private val cbor = CoseMac0Serializer(headerSerializer, payloadSerializer)

    override val descriptor: SerialDescriptor = cbor.descriptor

    override fun serialize(encoder: Encoder, value: CoseMac0<H, P>) {
        if (encoder is JsonEncoder) encoder.encodeString(value.encodeToByteArray().encodeToString(Base64Strict))
        else encoder.encodeSerializableValue(cbor, value)
    }

    override fun deserialize(decoder: Decoder): CoseMac0<H, P> =
        if (decoder is JsonDecoder) CoseMac0.Raw(decoder.decodeString().decodeToByteArray(Base64()))
            .typed(payloadSerializer, headerSerializer)
        else decoder.decodeSerializableValue(cbor)
}

/** Serializes [IssuerSigned.issuerAuth], see [CoseSign1JsonCompatibleSerializer]. */
object IssuerAuthSerializer : CoseSign1JsonCompatibleSerializer<CoseHeaderLegacy, MobileSecurityObject>(
    CoseHeaderLegacy.serializer(), MobileSecurityObject.serializer()
)

/** Serializes a `COSE_Sign1` with a detached or byte string payload, see [CoseSign1JsonCompatibleSerializer]. */
object CoseSign1BytesSerializer : CoseSign1JsonCompatibleSerializer<CoseHeaderLegacy, ByteArray>(
    CoseHeaderLegacy.serializer(), ByteArraySerializer()
)

/** Serializes a `COSE_Mac0` with a detached or byte string payload, see [CoseMac0JsonCompatibleSerializer]. */
object CoseMac0BytesSerializer : CoseMac0JsonCompatibleSerializer<CoseHeaderLegacy, ByteArray>(
    CoseHeaderLegacy.serializer(), ByteArraySerializer()
)
