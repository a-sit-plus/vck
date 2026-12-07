package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import kotlinx.serialization.Serializable
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray

@Serializable
private data class Payload(val first: String, val second: Int)

@Serializable
private data class Holder(
    @Serializable(with = ReserializableByteStringSerializer::class)
    val payload: ByteStringWrapper<Payload>,
)

val ReserializableByteStringSerializerTest by matrixSuite {

    val payload = Payload("first", 2)

    "serializes a decoded value again to the bytes it was decoded from" {
        val received = coseCompliantSerializer.encodeToByteArray(payload).withReversedKeys()
        val encoded = coseCompliantSerializer.encodeToByteArray(Holder(ByteStringWrapper(payload, received)))

        val decoded = coseCompliantSerializer.decodeFromByteArray<Holder>(encoded)

        decoded.payload.value shouldBe payload
        decoded.payload.serialized shouldBe received
        coseCompliantSerializer.encodeToByteArray(decoded) shouldBe encoded
    }

    "encodes the value of a wrapper without bytes" {
        val encoded = coseCompliantSerializer.encodeToByteArray(Holder(ByteStringWrapper(payload)))

        val decoded = coseCompliantSerializer.decodeFromByteArray<Holder>(encoded)

        decoded.payload.value shouldBe payload
        decoded.payload.serialized shouldBe coseCompliantSerializer.encodeToByteArray(payload)
        coseCompliantSerializer.encodeToByteArray(decoded) shouldBe encoded
    }
}
