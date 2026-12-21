package at.asitplus.iso

import at.asitplus.iso.IssuerSignedItem.Companion.PROP_DIGEST_ID
import at.asitplus.iso.IssuerSignedItem.Companion.PROP_ELEMENT_ID
import at.asitplus.iso.IssuerSignedItem.Companion.PROP_ELEMENT_VALUE
import at.asitplus.iso.IssuerSignedItem.Companion.PROP_RANDOM
import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray
import kotlin.random.Random

/**
 * The serializers of ISO mdoc items need no namespace: the wire format stays the same, and the deprecated overloads
 * that take a namespace still work.
 */
val NamespaceFreeSerializersTest by matrixSuite {

    "an IssuerSigned with two namespaces round-trips, keeping the bytes of each item" {
        // An item in a non-preferred encoding: the digest ID 1 in two bytes, as only the received bytes match the MSO
        fun receivedItem(elementIdentifier: String, value: String) = cborMap(
            cbor(PROP_DIGEST_ID) to byteArrayOf(0x18, 0x01),
            cbor(PROP_RANDOM) to cbor(Random.nextBytes(16)),
            cbor(PROP_ELEMENT_ID) to cbor(elementIdentifier),
            cbor(PROP_ELEMENT_VALUE) to cbor(value),
        ).let { ByteStringWrapper(IssuerSignedItemSerializer.deserialize(CborRaw.deserialize(it)), it) }
        val namespaces = mapOf(
            "org.example.one" to IssuerSignedList(listOf(receivedItem("a", "1"), receivedItem("b", "2"))),
            "org.example.two" to IssuerSignedList(listOf(receivedItem("a", "3"))),
        )
        val issuerSigned = IssuerSigned.fromIssuerSignedLists(namespaces, detachedCoseSign1<MobileSecurityObject>())

        val parsed = coseCompliantSerializer.decodeFromByteArray<IssuerSigned>(
            coseCompliantSerializer.encodeToByteArray(issuerSigned)
        )

        parsed shouldBe issuerSigned
        parsed.namespaces!!.mapValues { it.value.entries.map { it.serialized.toList() } } shouldBe
                namespaces.mapValues { it.value.entries.map { it.serialized.toList() } }
        parsed.namespaces!!.getValue("org.example.two").entries.single().value.elementValue.text() shouldBe "3"
    }

    @Suppress("DEPRECATION")
    "the deprecated invoke with a namespace returns the serializer itself" {
        val serializers = listOf(
            IssuerSignedItemSerializer("ns", "id"),
            IssuerSignedListSerializer("ns"),
            ZkSignedItemSerializer("ns"),
            ZkSignedListSerializer("ns"),
            DeviceSignedItemListSerializer("ns"),
        )

        serializers[0] shouldBeSameInstanceAs IssuerSignedItemSerializer
        serializers[1] shouldBeSameInstanceAs IssuerSignedListSerializer
        serializers[2] shouldBeSameInstanceAs ZkSignedItemSerializer
        serializers[3] shouldBeSameInstanceAs ZkSignedListSerializer
        serializers[4] shouldBeSameInstanceAs DeviceSignedItemListSerializer
    }

    @Suppress("DEPRECATION")
    "the deprecated factories with a namespace build what the ones without do" {
        val item = IssuerSignedItem(1u, Random.nextBytes(16), "id", ElementValue.text("value"))

        val list = IssuerSignedList.fromIssuerSignedItems(listOf(item), "ns")
        val digest = ValueDigest.fromIssuerSignedItem(item, "ns")

        list shouldBe IssuerSignedList.fromIssuerSignedItems(listOf(item))
        list.entries.single().serialized.toList() shouldBe
                IssuerSignedList.fromIssuerSignedItems(listOf(item)).entries.single().serialized.toList()
        digest shouldBe ValueDigest.fromIssuerSignedItem(item)
    }
}
