package at.asitplus.iso

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.datetime.LocalDate
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import kotlin.time.Instant

@OptIn(ExperimentalStdlibApi::class)
val ElementValueTest by matrixSuite {

    "builders write the encodings of ISO/IEC DIS 18013-5:2026, 13.4.2" - {
        "fullDate is a text string with tag 1004" {
            val value = ElementValue.fullDate(LocalDate(1990, 1, 1))

            value.encoded.toHexString() shouldBe "d903ec6a313939302d30312d3031"
        }
        "dateTime is a text string with tag 0" {
            val value = ElementValue.dateTime(Instant.parse("2024-01-01T10:00:00Z"))

            value.encoded.toHexString() shouldBe "c074323032342d30312d30315431303a30303a30305a"
        }
        "text" {
            val value = ElementValue.text("Max")

            value.encoded.toHexString() shouldBe "634d6178"
        }
        "integer" {
            val value = listOf(ElementValue.integer(1000L), ElementValue.integer(-1L), ElementValue.integer(42u))

            value.map { it.encoded.toHexString() } shouldBe listOf("1903e8", "20", "182a")
        }
        "bytes" {
            val value = ElementValue.bytes(byteArrayOf(1, 2, 3))

            value.encoded.toHexString() shouldBe "43010203"
        }
        "bool" {
            val value = listOf(ElementValue.bool(true), ElementValue.bool(false))

            value.map { it.encoded.toHexString() } shouldBe listOf("f5", "f4")
        }
        "of encodes like coseCompliantSerializer" {
            val list = listOf("a", "b")

            val value = ElementValue.of(list, ListSerializer(String.serializer()))

            value.encoded shouldBe coseCompliantSerializer.encodeToByteArray(ListSerializer(String.serializer()), list)
        }
    }

    "FullDateSerializer" - {
        "round-trips in CBOR, tagged" {
            val date = LocalDate(2019, 10, 20)

            val decoded = ElementValue.fullDate(date).decodeAs(FullDateSerializer)

            decoded shouldBe date
        }
        "round-trips in JSON as a plain string" {
            val date = LocalDate(2019, 10, 20)

            val json = Json.encodeToString(FullDateSerializer, date)

            json shouldBe "\"2019-10-20\""
            Json.decodeFromString(FullDateSerializer, json) shouldBe date
        }
        "keeps its tag in a property of a structure" {
            val holder = DateHolder(LocalDate(2019, 10, 20), Instant.parse("2024-01-01T10:00:00Z"))

            val encoded = coseCompliantSerializer.encodeToByteArray(DateHolder.serializer(), holder)

            encoded.toHexString() shouldBe "a2" +
                    "6164" + "d903ec6a323031392d31302d3230" +
                    "6174" + "c074323032342d30312d30315431303a30303a30305a"
            coseCompliantSerializer.decodeFromByteArray(DateHolder.serializer(), encoded) shouldBe holder
        }
        "rejects an untagged text string" {
            val value = ElementValue.text("2019-10-20")

            val result = catchingUnwrapped { value.decodeAs(FullDateSerializer) }

            result.exceptionOrNull().shouldBeInstanceOf<SerializationException>()
        }
        "rejects a text string with another tag" {
            val value = ElementValue.text("2019-10-20").tagged(0uL)

            val result = catchingUnwrapped { value.decodeAs(FullDateSerializer) }

            result.exceptionOrNull().shouldBeInstanceOf<SerializationException>()
        }
        "rejects a text string with a further tag" {
            val value = ElementValue.fullDate(LocalDate(2019, 10, 20)).tagged(32uL)

            val result = catchingUnwrapped { value.decodeAs(FullDateSerializer) }

            result.exceptionOrNull().shouldBeInstanceOf<SerializationException>()
        }
        "rejects an integer with tag 1004" {
            val value = ElementValue.integer(1L).tagged(1004uL)

            val result = catchingUnwrapped { value.decodeAs(FullDateSerializer) }

            result.exceptionOrNull().shouldBeInstanceOf<SerializationException>()
        }
        "rejects a tagged text string that is no full-date" {
            val value = ElementValue.text("tomorrow").tagged(1004uL)

            val result = catchingUnwrapped { value.decodeAs(FullDateSerializer) }

            result.exceptionOrNull().shouldBeInstanceOf<SerializationException>()
        }
    }

    "DateTimeSerializer" - {
        "round-trips in CBOR, tagged" {
            val instant = Instant.parse("2024-01-01T10:00:00Z")

            val decoded = ElementValue.dateTime(instant).decodeAs(DateTimeSerializer)

            decoded shouldBe instant
        }
        "decodes a date-time with an offset and fractional seconds" {
            val value = ElementValue.text("2024-01-01T10:00:00.5+01:00").tagged(0uL)

            val decoded = value.decodeAs(DateTimeSerializer)

            decoded shouldBe Instant.parse("2024-01-01T09:00:00.5Z")
        }
        "round-trips in JSON as a plain string" {
            val instant = Instant.parse("2024-01-01T10:00:00Z")

            val json = Json.encodeToString(DateTimeSerializer, instant)

            json shouldBe "\"2024-01-01T10:00:00Z\""
            Json.decodeFromString(DateTimeSerializer, json) shouldBe instant
        }
        "rejects an untagged text string" {
            val value = ElementValue.text("2024-01-01T10:00:00Z")

            val result = catchingUnwrapped { value.decodeAs(DateTimeSerializer) }

            result.exceptionOrNull().shouldBeInstanceOf<SerializationException>()
        }
        "rejects a text string with another tag" {
            val value = ElementValue.text("2024-01-01T10:00:00Z").tagged(1004uL)

            val result = catchingUnwrapped { value.decodeAs(DateTimeSerializer) }

            result.exceptionOrNull().shouldBeInstanceOf<SerializationException>()
        }
    }
}

@Serializable
private data class DateHolder(
    @SerialName("d")
    @Serializable(with = FullDateSerializer::class)
    val date: LocalDate,
    @SerialName("t")
    @Serializable(with = DateTimeSerializer::class)
    val dateTime: Instant,
)
