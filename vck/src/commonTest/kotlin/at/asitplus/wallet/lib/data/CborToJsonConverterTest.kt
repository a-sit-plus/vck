package at.asitplus.wallet.lib.data

import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/** One test per rule of RFC 8949, Section 6.1, with the CBOR in hex, mostly from the examples of RFC 8949, Appendix A. */
@OptIn(ExperimentalStdlibApi::class)
val CborToJsonConverterTest by matrixSuite {

    fun convert(hex: String): JsonElement = CborToJsonConverter.toJsonElement(CborRaw.deserialize(hex.hexToByteArray()))

    "integers become numbers" - {
        "unsigned" {
            val json = convert("1903e8")

            json shouldBe JsonPrimitive(1000)
        }
        "negative" {
            val json = convert("3903e7")

            json shouldBe JsonPrimitive(-1000)
        }
        "in a non-preferred encoding" {
            val json = convert("1b0000000000000001")

            json shouldBe JsonPrimitive(1)
        }
        "the largest unsigned one, beyond Long, with its exact decimal" {
            val json = convert("1bffffffffffffffff")

            json.toString() shouldBe "18446744073709551615"
        }
        "the smallest negative one, beyond Long, with its exact decimal" {
            val json = convert("3bffffffffffffffff")

            json.toString() shouldBe "-18446744073709551616"
        }
        "the bounds of Long" {
            val json = listOf(convert("1b7fffffffffffffff"), convert("3b7fffffffffffffff"))

            json shouldBe listOf(JsonPrimitive(Long.MAX_VALUE), JsonPrimitive(Long.MIN_VALUE))
        }
        "just beyond the bounds of Long" {
            val json = listOf(convert("1b8000000000000000"), convert("3b8000000000000000"))

            json.map { it.toString() } shouldBe listOf("9223372036854775808", "-9223372036854775809")
        }
    }

    "a byte string becomes base64url without padding" {
        val json = convert("44fbff0102")

        json shouldBe JsonPrimitive("-_8BAg")
    }

    "a text string becomes a string, escaped in JSON" {
        val json = convert("6a22615c620a63e282ac22")

        json shouldBe JsonPrimitive("\"a\\b\nc€\"")
        json.toString() shouldBe "\"\\\"a\\\\b\\nc€\\\"\""
    }

    "arrays and maps" - {
        "nested arrays and maps become arrays and objects" {
            // {"a": 1, "b": [2, 3, {"c": "d"}]}
            val json = convert("a26161016162830203a161636164")

            json shouldBe buildJsonObject {
                put("a", 1)
                put("b", JsonArray(listOf(JsonPrimitive(2), JsonPrimitive(3), buildJsonObject { put("c", "d") })))
            }
        }
        "a map with an integer key becomes the substitute" {
            // {"a": 1, 2: 3}
            val json = convert("a26161010203")

            json shouldBe JsonNull
        }
        "a map with a tagged text key becomes the substitute" {
            // {32("a"): 1}
            val json = convert("a1d820616101")

            json shouldBe JsonNull
        }
        "a map with a non-text key nested in a map becomes the substitute there only" {
            // {"a": {1: 2}}
            val json = convert("a16161a10102")

            json shouldBe buildJsonObject { put("a", JsonNull) }
        }
        "an empty map becomes an empty object" {
            val json = convert("a0")

            json shouldBe buildJsonObject { }
        }
    }

    "simple values" - {
        "false, true and null" {
            val json = listOf(convert("f4"), convert("f5"), convert("f6"))

            json shouldBe listOf(JsonPrimitive(false), JsonPrimitive(true), JsonNull)
        }
        "undefined becomes the substitute" {
            val json = convert("f7")

            json shouldBe JsonNull
        }
        "simple(16) and simple(255) become the substitute" {
            val json = listOf(convert("f0"), convert("f8ff"))

            json shouldBe listOf(JsonNull, JsonNull)
        }
    }

    "floating-point numbers" - {
        "finite ones of half, single and double precision become numbers" {
            val json = listOf(convert("f93e00"), convert("fa47c35000"), convert("fb3ff199999999999a"))

            json shouldBe listOf(JsonPrimitive(1.5), JsonPrimitive(100000.0), JsonPrimitive(1.1))
        }
        "NaN and the infinities become the substitute" {
            val json = listOf(convert("f97e00"), convert("f97c00"), convert("fbfff0000000000000"))

            json shouldBe listOf(JsonNull, JsonNull, JsonNull)
        }
    }

    "bignums" - {
        "tag 2 becomes the base64url string of its byte string" {
            // 18446744073709551616
            val json = convert("c249010000000000000000")

            json shouldBe JsonPrimitive("AQAAAAAAAAAA")
        }
        "tag 3 becomes the base64url string of its byte string, with a leading ~" {
            // -18446744073709551617
            val json = convert("c349010000000000000000")

            json shouldBe JsonPrimitive("~AQAAAAAAAAAA")
        }
        "tag 2 on another type is ignored like any other tag" {
            val json = convert("c26161")

            json shouldBe JsonPrimitive("a")
        }
    }

    "encoding hints" - {
        "tag 21 on a byte string becomes base64url without padding" {
            val json = convert("d54401020304")

            json shouldBe JsonPrimitive("AQIDBA")
        }
        "tag 22 on a byte string becomes base64 with padding" {
            val json = convert("d64401020304")

            json shouldBe JsonPrimitive("AQIDBA==")
        }
        "tag 22 keeps the standard alphabet" {
            val json = convert("d643fbff01")

            json shouldBe JsonPrimitive("+/8B")
        }
        "tag 23 on a byte string becomes base16 in upper case" {
            val json = convert("d74401020aff")

            json shouldBe JsonPrimitive("01020AFF")
        }
        "a hint on an array applies to its byte strings, unless another hint is nearer" {
            // 23([h'0aff', 22(h'0102'), {"k": h'0b'}])
            val json = convert("d783420affd6420102a1616b410b")

            json shouldBe JsonArray(
                listOf(JsonPrimitive("0AFF"), JsonPrimitive("AQI="), buildJsonObject { put("k", "0B") })
            )
        }
    }

    "other tags" - {
        "a full-date becomes its text" {
            // 1004("1990-01-01")
            val json = convert("d903ec6a313939302d30312d3031")

            json shouldBe JsonPrimitive("1990-01-01")
        }
        "a date-time becomes its text exactly as encoded" {
            // 0("2024-01-01T10:00:00.5+01:00")
            val json = convert("c0781b323032342d30312d30315431303a30303a30302e352b30313a3030")

            json shouldBe JsonPrimitive("2024-01-01T10:00:00.5+01:00")
        }
        "an embedded data item (tag 24) becomes the base64url string of its byte string" {
            // 24(<<{"a": 1}>>)
            val json = convert("d81844a1616101")

            json shouldBe JsonPrimitive("oWFhAQ")
        }
        "an unknown tag around an array is ignored" {
            val json = convert("d9ffff820102")

            json shouldBe JsonArray(listOf(JsonPrimitive(1), JsonPrimitive(2)))
        }
    }

    "indefinite lengths" - {
        "arrays and maps become arrays and objects" {
            // [_ 1, {_ "a": 2}]
            val json = convert("9f01bf616102ffff")

            json shouldBe JsonArray(listOf(JsonPrimitive(1), buildJsonObject { put("a", 2) }))
        }
        "the chunks of strings are joined" {
            // [(_ "strea", "ming"), (_ h'0102', h'030405')]
            val json = convert("827f657374726561646d696e67ff5f42010243030405ff")

            json shouldBe JsonArray(listOf(JsonPrimitive("streaming"), JsonPrimitive("AQIDBAU")))
        }
    }

    "converted JSON is valid JSON" {
        val json = convert("a26161016162830203a161636164")

        Json.parseToJsonElement(json.toString()) shouldBe json
    }
}
