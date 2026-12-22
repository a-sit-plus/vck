package at.asitplus.iso

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.serialization.SerializationException
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray
import kotlinx.serialization.json.Json

/**
 * The serialized form of [IssuerSignedList] and [DeviceNameSpaces], in hex written out by hand from ISO/IEC DIS
 * 18013-5:2026, 10.3.3:
 * ```
 * IssuerNameSpaces = { + NameSpace => [ + IssuerSignedItemBytes ] }
 * IssuerSignedItemBytes = #6.24(bstr .cbor IssuerSignedItem)
 * DeviceNameSpaces = { * NameSpace => DeviceSignedItems }
 * DeviceSignedItems = { + DataElementIdentifier => DataElementValue }
 * ```
 */
@OptIn(ExperimentalStdlibApi::class)
val IssuerSignedListWireFormatTest by matrixSuite {

    val item = IssuerSignedItem(0u, ByteArray(16), "a", ElementValue.text("Max"))
    val itemHex = "a4" + // map(4)
            "6864696765737449" + "44" + "00" + // "digestID": 0
            "6672616e646f6d" + "50" + "00".repeat(16) + // "random": h'00…00'
            "71656c656d656e744964656e746966696572" + "6161" + // "elementIdentifier": "a"
            "6c656c656d656e7456616c7565" + "634d6178" // "elementValue": "Max"

    "an item is an array element, a byte string of its encoding tagged with 24" {
        val list = IssuerSignedList.fromIssuerSignedItems(listOf(item))

        val serialized = coseCompliantSerializer.encodeToByteArray(IssuerSignedListSerializer, list)

        //                                 array(1) tag(24) bytes(72)
        serialized.toHexString() shouldBe "81" + "d818" + "5848" + itemHex
    }

    "an item without the bytes it was decoded from is encoded from its value, with the same form" {
        val list = IssuerSignedList(listOf(ByteStringWrapper(item)))

        val serialized = coseCompliantSerializer.encodeToByteArray(IssuerSignedListSerializer, list)

        serialized.toHexString() shouldBe "81" + "d818" + "5848" + itemHex
    }

    "IssuerSigned has the lists by namespace" {
        val issuerSigned = IssuerSigned.fromIssuerSignedItems(
            mapOf("ns" to listOf(item)),
            detachedCoseSign1<MobileSecurityObject>(),
        )

        val serialized = coseCompliantSerializer.encodeToByteArray(issuerSigned).toHexString()

        //                         "nameSpaces"                 map(1) "ns"   array(1) tag(24) bytes(72)
        serialized.contains("6a6e616d65537061636573" + "a1" + "626e73" + "81" + "d818" + "5848" + itemHex) shouldBe true
    }

    "a received list decodes, keeping the bytes of each item" {
        val received = ("82" + "d818" + "5848" + itemHex + "d818" + "5848" + itemHex).hexToByteArray()

        val parsed = coseCompliantSerializer.decodeFromByteArray(IssuerSignedListSerializer, received)

        parsed.entries.map { it.value } shouldBe listOf(item, item)
        parsed.entries.map { it.serialized.toHexString() } shouldBe listOf(itemHex, itemHex)
        coseCompliantSerializer.encodeToByteArray(IssuerSignedListSerializer, parsed).toHexString() shouldBe
                received.toHexString()
    }

    listOf(
        "without tag 24" to "81" + "5848" + itemHex,
        "with another tag" to "81" + "d819" + "5848" + itemHex,
        "as the item itself instead of a byte string" to "81" + "d818" + itemHex,
    ).forEach { (name, hex) ->
        "an item $name is rejected" {
            val result = catchingUnwrapped {
                coseCompliantSerializer.decodeFromByteArray(IssuerSignedListSerializer, hex.hexToByteArray())
            }

            result.exceptionOrNull().shouldBeInstanceOf<SerializationException>()
        }
    }

    "in JSON, e.g. of a stored credential, an item is the array of the bytes of its encoding, as before" {
        val list = IssuerSignedList.fromIssuerSignedItems(listOf(item))

        val json = Json.encodeToString(IssuerSignedListSerializer, list)

        json shouldBe "[" + itemHex.hexToByteArray().joinToString(",", "[", "]") + "]"
        Json.decodeFromString(IssuerSignedListSerializer, json).entries.single().apply {
            value shouldBe item
            serialized.toHexString() shouldBe itemHex
        }
    }

    "DeviceNameSpaces are maps of the data element values by identifier, by namespace" {
        val deviceNameSpaces = DeviceNameSpaces(
            mapOf("ns" to DeviceSignedItemList(listOf(DeviceSignedItem("a", ElementValue.text("Max")))))
        )

        val serialized = coseCompliantSerializer.encodeToByteArray(deviceNameSpaces)

        //                                 map(1) "ns"      map(1) "a"    "Max"
        serialized.toHexString() shouldBe "a1" + "626e73" + "a1" + "6161" + "634d6178"
        coseCompliantSerializer.decodeFromByteArray<DeviceNameSpaces>(serialized) shouldBe deviceNameSpaces
    }
}
