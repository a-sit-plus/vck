package at.asitplus.iso

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json

/**
 * The serialized form of [ValueDigestList] and [ItemsRequestList], in hex written out by hand from ISO/IEC DIS
 * 18013-5:2026:
 * ```
 * DigestIDs = { + DigestID => Digest }               ; DigestID = uint, Digest = bstr (12.3.5)
 * DataElements = { + DataElementIdentifier => IntentToRetain }  ; tstr => bool (10.2.3)
 * ```
 */
@OptIn(ExperimentalStdlibApi::class)
val InlineMapWireFormatTest by matrixSuite {

    "ValueDigestList" - {
        val digests = ValueDigestList(
            listOf(
                ValueDigest(0u, byteArrayOf(1, 2)),
                ValueDigest(23u, byteArrayOf(3)),
            )
        )
        //               map(2) 0    h'0102'     23     h'03'
        val digestsHex = "a2" + "00" + "420102" + "17" + "4103"

        "is a map of digests by digest ID" {
            val serialized = coseCompliantSerializer.encodeToByteArray(ValueDigestListSerializer, digests)

            serialized.toHexString() shouldBe digestsHex
            coseCompliantSerializer.decodeFromByteArray(ValueDigestListSerializer, serialized) shouldBe digests
        }

        "keeps the order of the digest IDs" {
            val received = ("a2" + "17" + "4103" + "00" + "420102").hexToByteArray()

            val parsed = coseCompliantSerializer.decodeFromByteArray(ValueDigestListSerializer, received)

            parsed.entries.map { it.key } shouldBe listOf(23u, 0u)
        }

        "has digest IDs up to the largest UInt as unsigned integers" {
            val large = ValueDigestList(listOf(ValueDigest(UInt.MAX_VALUE, byteArrayOf(1))))

            val serialized = coseCompliantSerializer.encodeToByteArray(ValueDigestListSerializer, large)

            //                                 map(1) uint(4294967295) h'01'
            serialized.toHexString() shouldBe "a1" + "1affffffff" + "4101"
            coseCompliantSerializer.decodeFromByteArray(ValueDigestListSerializer, serialized) shouldBe large
        }

        listOf(
            "a negative digest ID" to "a1" + "20" + "4101",
            "a digest ID beyond UInt" to "a1" + "1b0000000100000000" + "4101",
            "a text digest ID" to "a1" + "6161" + "4101",
            "a digest that is no byte string" to "a1" + "00" + "6161",
        ).forEach { (name, hex) ->
            "rejects $name" {
                val result = catchingUnwrapped {
                    coseCompliantSerializer.decodeFromByteArray(ValueDigestListSerializer, hex.hexToByteArray())
                }

                result.exceptionOrNull().shouldBeInstanceOf<SerializationException>()
            }
        }
    }

    "ItemsRequestList" - {
        val request = ItemsRequestList(
            listOf(
                SingleItemsRequest("b", true),
                SingleItemsRequest("a", false),
            )
        )
        //               map(2) "b"      true   "a"      false
        val requestHex = "a2" + "6162" + "f5" + "6161" + "f4"

        "is a map of the intent to retain by data element identifier, in order" {
            val serialized = coseCompliantSerializer.encodeToByteArray(ItemsRequestListSerializer, request)

            serialized.toHexString() shouldBe requestHex
            coseCompliantSerializer.decodeFromByteArray(ItemsRequestListSerializer, serialized) shouldBe request
        }

        "is a JSON object in JSON" {
            val json = Json.encodeToString(ItemsRequestListSerializer, request)

            json shouldBe """{"b":true,"a":false}"""
            Json.decodeFromString(ItemsRequestListSerializer, json) shouldBe request
        }

        listOf(
            "an integer identifier" to "a1" + "01" + "f5",
            "an intent to retain that is no boolean" to "a1" + "6161" + "01",
            "no data element" to "a0",
        ).forEach { (name, hex) ->
            "rejects $name" {
                val result = catchingUnwrapped {
                    coseCompliantSerializer.decodeFromByteArray(ItemsRequestListSerializer, hex.hexToByteArray())
                }

                result.exceptionOrNull().shouldBeInstanceOf<Exception>()
            }
        }
    }
}
