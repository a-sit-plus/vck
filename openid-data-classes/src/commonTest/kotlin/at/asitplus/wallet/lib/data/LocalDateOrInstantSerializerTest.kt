package at.asitplus.wallet.lib.data

import at.asitplus.iso.cbor
import at.asitplus.iso.cborHead
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.shouldBe
import kotlinx.datetime.LocalDate
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import kotlin.time.Instant

val LocalDateOrInstantSerializerTest by matrixSuite {

    "CBOR: encodes a LocalDate tagged as a full-date (1004) and an Instant tagged as a date-time (0)" {
        val values = listOf(
            LocalDateOrInstant.LocalDate(LocalDate(1990, 1, 1)),
            LocalDateOrInstant.Instant(Instant.parse("1990-01-01T12:00:00Z")),
        )

        val serialized = coseCompliantSerializer.encodeToByteArray(ListSerializer(LocalDateOrInstantSerializer), values)

        serialized shouldBe cborHead(4, 2u) +
                cborHead(6, 1004u) + cbor("1990-01-01") +
                cborHead(6, 0u) + cbor("1990-01-01T12:00:00Z")
    }

    "CBOR: decodes a text string tagged as a full-date (1004) as a LocalDate" {
        val serialized = cborHead(6, 1004u) + cbor("1990-01-01")

        val parsed = coseCompliantSerializer.decodeFromByteArray(LocalDateOrInstantSerializer, serialized)

        parsed shouldBe LocalDateOrInstant.LocalDate(LocalDate(1990, 1, 1))
    }

    "CBOR: decodes a text string tagged as a date-time (0) as an Instant" {
        val serialized = cborHead(6, 0u) + cbor("1990-01-01T12:00:00Z")

        val parsed = coseCompliantSerializer.decodeFromByteArray(LocalDateOrInstantSerializer, serialized)

        parsed shouldBe LocalDateOrInstant.Instant(Instant.parse("1990-01-01T12:00:00Z"))
    }

    "CBOR: rejects a full-date tagged as a date-time, as the tag decides the type" {
        val serialized = cborHead(6, 0u) + cbor("1990-01-01")

        shouldThrowAny { coseCompliantSerializer.decodeFromByteArray(LocalDateOrInstantSerializer, serialized) }
    }

    "CBOR: decodes an untagged text string by its length" {
        val serialized = cbor("1990-01-01")

        val parsed = coseCompliantSerializer.decodeFromByteArray(LocalDateOrInstantSerializer, serialized)

        parsed shouldBe LocalDateOrInstant.LocalDate(LocalDate(1990, 1, 1))
    }

    "JSON: decodes a string by its length" {
        val serialized = "[\"1990-01-01\",\"1990-01-01T12:00:00Z\"]"

        val parsed = Json.decodeFromString(ListSerializer(LocalDateOrInstantSerializer), serialized)

        parsed shouldBe listOf(
            LocalDateOrInstant.LocalDate(LocalDate(1990, 1, 1)),
            LocalDateOrInstant.Instant(Instant.parse("1990-01-01T12:00:00Z")),
        )
    }
}
