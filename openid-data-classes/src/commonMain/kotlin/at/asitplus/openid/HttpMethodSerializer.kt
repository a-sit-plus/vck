package at.asitplus.openid

import io.ktor.http.*
import kotlinx.serialization.KSerializer
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/** Serializes an [HttpMethod] as its name, which is case-sensitive (RFC 9110, 9.1). */
object HttpMethodSerializer : KSerializer<HttpMethod> {

    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("HttpMethodSerializer", PrimitiveKind.STRING)

    override fun deserialize(decoder: Decoder): HttpMethod = HttpMethod.parse(decoder.decodeString())

    override fun serialize(encoder: Encoder, value: HttpMethod) {
        encoder.encodeString(value.value)
    }
}
