package at.asitplus.iso

import at.asitplus.iso.IssuerSignedItem.Companion.PROP_DIGEST_ID
import at.asitplus.iso.IssuerSignedItem.Companion.PROP_ELEMENT_ID
import at.asitplus.iso.IssuerSignedItem.Companion.PROP_ELEMENT_VALUE
import at.asitplus.iso.IssuerSignedItem.Companion.PROP_RANDOM
import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import com.benasher44.uuid.uuid4
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.decodeFromHexString
import kotlinx.serialization.encodeToByteArray
import kotlinx.serialization.encodeToHexString
import kotlin.random.Random
import kotlin.random.nextULong
import kotlin.time.Clock

val IssuerSignedListSerializerTest by matrixSuite {

    "deserializes elementValue with its registered serializer once elementIdentifier is known" {
        val namespace = uuid4().toString()
        val elementIdentifier = uuid4().toString()

        CborCredentialSerializer.register(
            mapOf(elementIdentifier to ListNestedElementValue.serializer()), namespace
        )

        val item = IssuerSignedItem(
            digestId = 1u,
            random = Random.nextBytes(16),
            elementIdentifier = elementIdentifier,
            elementValue = ListNestedElementValue(Random.nextInt()),
        )

        val list = IssuerSignedList(listOf(ByteStringWrapper(item)))
        val serialized = coseCompliantSerializer.encodeToByteArray(IssuerSignedListSerializer(namespace), list)
        coseCompliantSerializer.decodeFromByteArray(IssuerSignedListSerializer(namespace), serialized) shouldBe list
    }

    "can deserialize any some data types in elementValue even when no custom deserializer is given" - {
        listOf(
                Clock.System.now(),
                Random.nextLong(),
                uuid4().toString(),
                true,
                false,
                Random.nextBytes(16),
                // Ints are not working, see test case below: Random.nextInt(),
            ).asData(nameFn = { "${it::class.simpleName ?: it.toString()} ($it)" }) test {
            val namespace = uuid4().toString()
            val elementIdentifier = uuid4().toString()

            val item = IssuerSignedItem(
                digestId = 1u,
                random = Random.nextBytes(16),
                elementIdentifier = elementIdentifier,
                elementValue = it
            )

            val list = IssuerSignedList(listOf(ByteStringWrapper(item)))
            val serialized = coseCompliantSerializer.encodeToByteArray(IssuerSignedListSerializer(namespace), list)
            val deserialized =
                coseCompliantSerializer.decodeFromByteArray(IssuerSignedListSerializer(namespace), serialized)
            deserialized shouldBe list
        }
    }

    "can't deserialize some data types in elementValue when no custom deserializer is given" - {
        listOf(
                Random.nextInt(),
            ).asData(nameFn = { it::class.simpleName ?: it.toString() }) test {
            val namespace = uuid4().toString()
            val elementIdentifier = uuid4().toString()

            val item = IssuerSignedItem(
                digestId = 1u,
                random = Random.nextBytes(16),
                elementIdentifier = elementIdentifier,
                elementValue = it
            )

            val list = IssuerSignedList(listOf(ByteStringWrapper(item)))
            val serialized = coseCompliantSerializer.encodeToByteArray(IssuerSignedListSerializer(namespace), list)
            // it can deserialize back, but ...
            val parsed = coseCompliantSerializer.decodeFromByteArray(IssuerSignedListSerializer(namespace), serialized)
            // ... it is not the same value anymore
            shouldThrowAny {
                parsed.shouldBe(list)
            }
        }
    }

    "serializes a deserialized item with the bytes it was decoded from" {
        val namespace = uuid4().toString()
        val item = IssuerSignedItem(
            digestId = 1u,
            random = Random.nextBytes(16),
            elementIdentifier = uuid4().toString(),
            elementValue = uuid4().toString(),
        )
        // Another key order than this library encodes, e.g. the one of the EUDI reference issuer
        val issued = cborMap(
            cbor(PROP_RANDOM) to cbor(item.random),
            cbor(PROP_DIGEST_ID) to cbor(item.digestId),
            cbor(PROP_ELEMENT_VALUE) to cbor(item.elementValue as String),
            cbor(PROP_ELEMENT_ID) to cbor(item.elementIdentifier),
        ).wrapInIssuerSignedListSerialized()

        val parsed = coseCompliantSerializer.decodeFromHexString(IssuerSignedListSerializer(namespace), issued)

        parsed.entries.single().value shouldBe item
        coseCompliantSerializer.encodeToHexString(IssuerSignedListSerializer(namespace), parsed)
            .lowercase() shouldBe issued.lowercase()
    }

    "keeps an item in a non-preferred encoding as received, the input of its digest" {
        val namespace = uuid4().toString()
        val item = IssuerSignedItem(
            digestId = 1u,
            random = Random.nextBytes(16),
            elementIdentifier = uuid4().toString(),
            elementValue = uuid4().toString(),
        )
        // The digest ID 1 in two bytes instead of one, valid but not preferred CBOR (RFC 8949, 4.1)
        val received = cborMap(
            cbor(PROP_DIGEST_ID) to byteArrayOf(0x18, 0x01),
            cbor(PROP_RANDOM) to cbor(item.random),
            cbor(PROP_ELEMENT_ID) to cbor(item.elementIdentifier),
            cbor(PROP_ELEMENT_VALUE) to cbor(item.elementValue as String),
        )

        val parsed = coseCompliantSerializer.decodeFromHexString(
            IssuerSignedListSerializer(namespace),
            received.wrapInIssuerSignedListSerialized(),
        )

        parsed.entries.single().apply {
            value shouldBe item
            serialized shouldBe received
        }
    }

    "serializes items created from their values with the bytes they carry" {
        val namespace = uuid4().toString()
        val item = IssuerSignedItem(
            digestId = 1u,
            random = Random.nextBytes(16),
            elementIdentifier = uuid4().toString(),
            elementValue = uuid4().toString(),
        )
        val list = IssuerSignedList.fromIssuerSignedItems(listOf(item), namespace)

        val parsed = coseCompliantSerializer.decodeFromByteArray(
            IssuerSignedListSerializer(namespace),
            coseCompliantSerializer.encodeToByteArray(IssuerSignedListSerializer(namespace), list),
        )

        parsed.entries.single().serialized shouldBe list.entries.single().serialized
    }

    "deserializes IssuerSignedItem with elementValue being a nested object before elementIdentifier" {
        val namespace = uuid4().toString()
        val elementIdentifier = uuid4().toString()

        CborCredentialSerializer.register(
            mapOf(elementIdentifier to ListNestedElementValue.serializer()), namespace
        )
        val elementValue = ListNestedElementValue(7)
        val item = IssuerSignedItem(
            digestId = 1u,
            random = Random.nextBytes(16),
            elementIdentifier = elementIdentifier,
            elementValue = elementValue,
        )

        val reordered = cborMap(
            cbor(PROP_DIGEST_ID) to cbor(item.digestId),
            cbor(PROP_RANDOM) to cbor(item.random),
            cbor(PROP_ELEMENT_VALUE) to cbor(elementValue),
            cbor(PROP_ELEMENT_ID) to cbor(item.elementIdentifier),
        )

        assertRoundtripWithIssuerSignedList(item, namespace, reordered)
    }

    "deserializes IssuerSignedItem with elementValue being a boolean before elementIdentifier" {
        val namespace = uuid4().toString()
        val elementIdentifier = uuid4().toString()

        CborCredentialSerializer.register(
            mapOf(elementIdentifier to Boolean.serializer()), namespace
        )
        val elementValue = Random.nextBoolean()
        val item = IssuerSignedItem(
            digestId = 1u,
            random = Random.nextBytes(16),
            elementIdentifier = elementIdentifier,
            elementValue = elementValue,
        )

        val reordered = cborMap(
            cbor(PROP_DIGEST_ID) to cbor(item.digestId),
            cbor(PROP_RANDOM) to cbor(item.random),
            cbor(PROP_ELEMENT_VALUE) to cbor(elementValue),
            cbor(PROP_ELEMENT_ID) to cbor(item.elementIdentifier),
        )

        assertRoundtripWithIssuerSignedList(item, namespace, reordered)
    }

    "deserializes IssuerSignedItem with elementValue being a ULong before elementIdentifier" {
        val namespace = uuid4().toString()
        val elementIdentifier = uuid4().toString()

        CborCredentialSerializer.register(
            mapOf(elementIdentifier to ULong.serializer()), namespace
        )
        val elementValue = Random.nextULong()
        val item = IssuerSignedItem(
            digestId = 1u,
            random = Random.nextBytes(16),
            elementIdentifier = elementIdentifier,
            elementValue = elementValue,
        )

        val reordered = cborMap(
            cbor(PROP_DIGEST_ID) to cbor(item.digestId),
            cbor(PROP_RANDOM) to cbor(item.random),
            cbor(PROP_ELEMENT_VALUE) to cborHead(0, elementValue),
            cbor(PROP_ELEMENT_ID) to cbor(item.elementIdentifier),
        )

        assertRoundtripWithIssuerSignedList(item, namespace, reordered)
    }

    "deserializes IssuerSignedItem with elementValue being a ByteArray before elementIdentifier" {
        val namespace = uuid4().toString()
        val elementIdentifier = uuid4().toString()

        CborCredentialSerializer.register(
            mapOf(elementIdentifier to ByteArraySerializer()), namespace
        )
        val elementValue = Random.nextBytes(16)
        val item = IssuerSignedItem(
            digestId = 1u,
            random = Random.nextBytes(16),
            elementIdentifier = elementIdentifier,
            elementValue = elementValue,
        )

        val reordered = cborMap(
            cbor(PROP_DIGEST_ID) to cbor(item.digestId),
            cbor(PROP_RANDOM) to cbor(item.random),
            cbor(PROP_ELEMENT_VALUE) to cbor(elementValue),
            cbor(PROP_ELEMENT_ID) to cbor(item.elementIdentifier),
        )

        assertRoundtripWithIssuerSignedList(item, namespace, reordered)
    }
}

private fun assertRoundtripWithIssuerSignedList(
    item: IssuerSignedItem,
    namespace: String,
    reordered: ByteArray
) {
    val list = IssuerSignedList(listOf(ByteStringWrapper(item)))
    val serialized = coseCompliantSerializer.encodeToHexString(IssuerSignedListSerializer(namespace), list)

    val serializedReordered = reordered.wrapInIssuerSignedListSerialized()
    serializedReordered shouldNotBe serialized

    coseCompliantSerializer.decodeFromHexString(IssuerSignedListSerializer(namespace), serialized) shouldBe list
    coseCompliantSerializer.decodeFromHexString(
        IssuerSignedListSerializer(namespace),
        serializedReordered
    ) shouldBe list
}

/** An [IssuerSignedList] of these bytes of an encoded `IssuerSignedItem`, as hex. */
private fun ByteArray.wrapInIssuerSignedListSerialized(): String = "81" + // array(1)
        "d818" +  // encoded cbor data item, tagged(24)
        coseCompliantSerializer.encodeToHexString(ByteArraySerializer(), this)

@Serializable
private data class ListNestedElementValue(val value: Int)
