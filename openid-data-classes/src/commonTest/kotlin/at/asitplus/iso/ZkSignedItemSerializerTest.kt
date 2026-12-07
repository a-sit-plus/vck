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

        test("round trip with a registered value") {
            CborCredentialSerializer.register(mapOf(it.elementId to RegisteredValue.serializer()), it.namespace)
            val item = ZkSignedItem(
                elementIdentifier = it.elementId,
                elementValue = RegisteredValue(name = uuid4().toString(), count = Random.nextInt()),
            )
            val serialized = coseCompliantSerializer.encodeToByteArray(ZkSignedItemSerializer(it.namespace), item)

            val parsed = coseCompliantSerializer.decodeFromByteArray(ZkSignedItemSerializer(it.namespace), serialized)

            parsed shouldBe item
        }

        test("deserialization with a registered value before its element identifier") {
            CborCredentialSerializer.register(mapOf(it.elementId to RegisteredValue.serializer()), it.namespace)
            val value = RegisteredValue(name = uuid4().toString(), count = Random.nextInt())
            val serialized = coseCompliantSerializer.encodeToByteArray(
                ValueFirstZkSignedItem.serializer(),
                ValueFirstZkSignedItem(value, it.elementId),
            )

            val parsed = coseCompliantSerializer.decodeFromByteArray(ZkSignedItemSerializer(it.namespace), serialized)

            parsed shouldBe ZkSignedItem(it.elementId, value)
        }

        test("deserialization with an unregistered text value") {
            val item = ZkSignedItem(elementIdentifier = it.elementId, elementValue = uuid4().toString())
            val serialized = coseCompliantSerializer.encodeToByteArray(ZkSignedItemSerializer(it.namespace), item)

            val parsed = coseCompliantSerializer.decodeFromByteArray(ZkSignedItemSerializer(it.namespace), serialized)

            parsed shouldBe item
        }
    }
}

/** A [ZkSignedItem] with its element value first, which canonical CBOR (RFC 8949, 4.2.1) does not require. */
@Serializable
private class ValueFirstZkSignedItem(
    @SerialName("elementValue") val elementValue: RegisteredValue,
    @SerialName("elementIdentifier") val elementIdentifier: String,
)
