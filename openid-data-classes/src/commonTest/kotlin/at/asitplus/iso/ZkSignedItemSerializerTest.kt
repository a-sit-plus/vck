package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import com.benasher44.uuid.uuid4
import io.kotest.matchers.shouldBe
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlin.random.Random

val ZkSignedItemSerializerTest by matrixSuite {

    fixture {
        object {
            val namespace = uuid4().toString()
            val elementId = uuid4().toString()
        }
    } - {

        test("round trip with a map value") {
            val item = ZkSignedItem(
                elementIdentifier = it.elementId,
                elementValue = ElementValue.of(
                    RegisteredValue(name = uuid4().toString(), count = Random.nextInt()),
                    RegisteredValue.serializer()
                ),
            )
            val serialized = coseCompliantSerializer.encodeToByteArray(ZkSignedItemSerializer(it.namespace), item)

            val parsed = coseCompliantSerializer.decodeFromByteArray(ZkSignedItemSerializer(it.namespace), serialized)

            parsed shouldBe item
        }

        test("deserialization with a value before its element identifier") {
            val value = RegisteredValue(name = uuid4().toString(), count = Random.nextInt())
            val serialized = coseCompliantSerializer.encodeToByteArray(
                ValueFirstZkSignedItem.serializer(),
                ValueFirstZkSignedItem(value, it.elementId),
            )

            val parsed = coseCompliantSerializer.decodeFromByteArray(ZkSignedItemSerializer(it.namespace), serialized)

            parsed shouldBe ZkSignedItem(it.elementId, ElementValue.of(value, RegisteredValue.serializer()))
            parsed.decodeElementValue(RegisteredValue.serializer()) shouldBe value
        }

        test("deserialization with a text value") {
            val item = ZkSignedItem(elementIdentifier = it.elementId, elementValue = ElementValue.text(uuid4().toString()))
            val serialized = coseCompliantSerializer.encodeToByteArray(ZkSignedItemSerializer(it.namespace), item)

            val parsed = coseCompliantSerializer.decodeFromByteArray(ZkSignedItemSerializer(it.namespace), serialized)

            parsed shouldBe item
        }

        test("a value with a tag and in a non-preferred encoding is encoded again byte for byte") {
            // {"elementIdentifier": <id>, "elementValue": 32("a") with its length in one more byte}
            val serialized = cborMap(
                cbor(ZkSignedItem.PROP_ELEMENT_ID) to cbor(it.elementId),
                cbor(ZkSignedItem.PROP_ELEMENT_VALUE) to byteArrayOf(0xd8.toByte(), 0x20, 0x78, 0x01, 0x61),
            )

            val parsed = coseCompliantSerializer.decodeFromByteArray(ZkSignedItemSerializer(it.namespace), serialized)

            coseCompliantSerializer.encodeToByteArray(ZkSignedItemSerializer(it.namespace), parsed) shouldBe serialized
        }
    }
}

/** A [ZkSignedItem] with its element value first, which canonical CBOR (RFC 8949, 4.2.1) does not require. */
@Serializable
private class ValueFirstZkSignedItem(
    @SerialName("elementValue") val elementValue: RegisteredValue,
    @SerialName("elementIdentifier") val elementIdentifier: String,
)
