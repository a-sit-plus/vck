package at.asitplus.iso

import at.asitplus.signum.indispensable.Signature
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import com.benasher44.uuid.uuid4
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldNotContain
import io.kotest.matchers.types.shouldBeInstanceOf
import io.matthewnelson.encoding.base16.Base16
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.SerializationException
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray
import kotlin.random.Random
import kotlin.random.nextUInt

val DeviceSignedItemSerializerTest by matrixSuite {

    "serialization with String" {
        val namespace = uuid4().toString()
        val elementIdentifier = uuid4().toString()
        val item = DeviceSignedItem(
            key = elementIdentifier,
            value = ElementValue.text(uuid4().toString()),
        )
        val deviceNameSpaces = DeviceNameSpaces(mapOf(namespace to DeviceSignedItemList(listOf(item))))

        val serialized = coseCompliantSerializer.encodeToByteArray(deviceNameSpaces)
        serialized.encodeToString(Base16(true)).shouldNotContain("D903EC")

        val parsed = coseCompliantSerializer.decodeFromByteArray<DeviceNameSpaces>(serialized)

        parsed shouldBe deviceNameSpaces
    }

    "document serialization with ByteArray" {
        val elementId = uuid4().toString()
        val namespace = uuid4().toString()
        val issuerSignedItem = IssuerSignedItem(
            digestId = Random.nextUInt(),
            random = Random.nextBytes(16),
            elementIdentifier = elementId,
            elementValue = ElementValue.bytes(Random.nextBytes(32)),
        )
        val deviceSignedItem = DeviceSignedItem(
            key = elementId,
            value = ElementValue.bytes(Random.nextBytes(32)),
        )
        val issuerAuth = detachedCoseSign1<MobileSecurityObject>()
        val deviceAuth = detachedCoseSign1<ByteArray>()

        val doc = Document(
            docType = uuid4().toString(),
            issuerSigned = IssuerSigned.fromIssuerSignedItems(
                mapOf(namespace to listOf(issuerSignedItem)),
                issuerAuth
            ),
            deviceSigned = DeviceSigned.fromDeviceSignedItems(
                mapOf(namespace to listOf(deviceSignedItem)),
                deviceAuth
            )
        )
        val serialized = coseCompliantSerializer.encodeToByteArray(doc)
        serialized.encodeToString(Base16(true)).shouldNotContain("D903EC")

        coseCompliantSerializer.decodeFromByteArray<Document>(serialized) shouldBe doc
    }

    "a received DeviceNameSpaces with a map value and a value in a non-preferred encoding encodes to the same bytes" {
        // {"ns": {"map": {"a": 32("b")}, "int": 1 in two bytes}}
        val received = cborMap(
            cbor("ns") to cborMap(
                cbor("map") to cborMap(cbor("a") to byteArrayOf(0xd8.toByte(), 0x20) + cbor("b")),
                cbor("int") to byteArrayOf(0x18, 0x01),
            ),
        )

        val parsed = coseCompliantSerializer.decodeFromByteArray<DeviceNameSpaces>(received)

        parsed.entries.getValue("ns").entries.map { it.key } shouldBe listOf("map", "int")
        parsed.entries.getValue("ns").entries.last().value.long() shouldBe 1L
        coseCompliantSerializer.encodeToByteArray(parsed) shouldBe received
    }

    "a data element identifier that is no text string is rejected" {
        val received = cborMap(cbor("ns") to cborMap(cbor(1) to cbor("value")))

        val result = catchingUnwrapped { coseCompliantSerializer.decodeFromByteArray<DeviceNameSpaces>(received) }

        result.exceptionOrNull().shouldBeInstanceOf<SerializationException>()
    }
}
