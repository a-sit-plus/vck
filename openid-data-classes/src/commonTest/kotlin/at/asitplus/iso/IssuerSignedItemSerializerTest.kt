package at.asitplus.iso

import at.asitplus.iso.IssuerSignedItem.Companion.PROP_DIGEST_ID
import at.asitplus.iso.IssuerSignedItem.Companion.PROP_ELEMENT_ID
import at.asitplus.iso.IssuerSignedItem.Companion.PROP_ELEMENT_VALUE
import at.asitplus.iso.IssuerSignedItem.Companion.PROP_RANDOM
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.data.LocalDateOrInstant
import at.asitplus.wallet.lib.data.LocalDateOrInstantSerializer
import com.benasher44.uuid.uuid4
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import io.matthewnelson.encoding.base16.Base16
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.datetime.LocalDate
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.decodeFromHexString
import kotlinx.serialization.encodeToHexString
import kotlin.random.Random
import kotlin.random.nextUInt
import kotlin.time.Clock
import kotlin.time.Instant

@OptIn(ExperimentalSerializationApi::class, ExperimentalStdlibApi::class)
val IssuerSignedItemSerializerTest by matrixSuite {

    fixture {
        object {
            val elementId = uuid4().toString()
        }
    } - {

        listOf(
            "text" to ElementValue.text(uuid4().toString()),
            "integer" to ElementValue.integer(Random.nextLong()),
            "boolean" to ElementValue.bool(Random.nextBoolean()),
            "byte string" to ElementValue.bytes(Random.nextBytes(32)),
            "map" to ElementValue.of(RegisteredValue(uuid4().toString(), Random.nextInt()), RegisteredValue.serializer()),
        ).forEach { (name, value) ->
            test("serialization with a $name") {
                val item = IssuerSignedItem(
                    digestId = Random.nextUInt(),
                    random = Random.nextBytes(16),
                    elementIdentifier = it.elementId,
                    elementValue = value,
                )

                val serialized = coseCompliantSerializer
                    .encodeToHexString(IssuerSignedItem.serializer(), item)

                serialized shouldContain "elementValue".toHex() + value.encoded.toHexString()
                coseCompliantSerializer
                    .decodeFromHexString(IssuerSignedItem.serializer(), serialized)
                    .shouldBe(item)
            }
        }

        test("serialization with a date-time, tagged") {
            val item = IssuerSignedItem(
                digestId = Random.nextUInt(),
                random = Random.nextBytes(16),
                elementIdentifier = it.elementId,
                elementValue = ElementValue.dateTime(Instant.fromEpochSeconds(Clock.System.now().epochSeconds)),
            )

            val serialized = coseCompliantSerializer
                .encodeToHexString(IssuerSignedItem.serializer(), item)

            //                                                   tag(0)  text(20)
            serialized shouldContain "elementValue".toHex() + "c0" + "74"
            coseCompliantSerializer
                .decodeFromHexString(IssuerSignedItem.serializer(), serialized)
                .shouldBe(item)
        }

        test("serialization with a full-date, tagged") {
            val item = IssuerSignedItem(
                digestId = Random.nextUInt(),
                random = Random.nextBytes(16),
                elementIdentifier = it.elementId,
                elementValue = ElementValue.fullDate(LocalDate(1990, 1, 1)),
            )

            val serialized = coseCompliantSerializer
                .encodeToHexString(IssuerSignedItem.serializer(), item)
            val parsed = coseCompliantSerializer
                .decodeFromHexString(IssuerSignedItem.serializer(), serialized)

            //                                                   tag(1004)  text(10)
            serialized shouldContain "elementValue".toHex() + "d903ec" + "6a"
            parsed shouldBe item
            parsed.decodeElementValue(FullDateSerializer) shouldBe LocalDate(1990, 1, 1)
        }

        test("serialization with LocalDateOrInstant, tagged by the type of its date") {
            val item = IssuerSignedItem(
                digestId = Random.nextUInt(),
                random = Random.nextBytes(16),
                elementIdentifier = it.elementId,
                elementValue = ElementValue.of(
                    LocalDateOrInstant.LocalDate(LocalDate(1990, 1, 1)),
                    LocalDateOrInstantSerializer
                ),
            )

            val serialized = coseCompliantSerializer
                .encodeToHexString(IssuerSignedItem.serializer(), item)
            val parsed = coseCompliantSerializer
                .decodeFromHexString(IssuerSignedItem.serializer(), serialized)

            //                                                   tag(1004)  text(10)
            serialized shouldContain "elementValue".toHex() + "d903ec" + "6a"
            parsed shouldBe item
        }

        test("deserialization keeps an untagged date as a text string, which is no full-date") {
            val serialized = cborMap(
                cbor(PROP_DIGEST_ID) to cbor(1L),
                cbor(PROP_RANDOM) to cbor(Random.nextBytes(16)),
                cbor(PROP_ELEMENT_ID) to cbor(it.elementId),
                cbor(PROP_ELEMENT_VALUE) to cbor("1990-01-01"),
            )

            val parsed = coseCompliantSerializer
                .decodeFromByteArray(IssuerSignedItem.serializer(), serialized)

            parsed.elementValue shouldBe ElementValue.text("1990-01-01")
            parsed.decodeElementValueOrNull(FullDateSerializer) shouldBe null
            catchingUnwrapped { parsed.decodeElementValue(FullDateSerializer) }
                .exceptionOrNull().shouldBeInstanceOf<SerializationException>()
        }

        test("deserialization with a value before its element identifier") {
            val value = RegisteredValue(name = uuid4().toString(), count = Random.nextInt())
            val random = Random.nextBytes(16)
            val digestId = Random.nextUInt()
            val serialized = coseCompliantSerializer.encodeToByteArray(
                ValueFirstIssuerSignedItem.serializer(),
                ValueFirstIssuerSignedItem(value, it.elementId, random, digestId.toLong()),
            )

            val parsed = coseCompliantSerializer.decodeFromByteArray(IssuerSignedItem.serializer(), serialized)

            parsed shouldBe IssuerSignedItem(digestId, random, it.elementId, ElementValue.of(value, RegisteredValue.serializer()))
            parsed.decodeElementValue(RegisteredValue.serializer()) shouldBe value
        }

        test("deserialization without a namespace") {
            val item = IssuerSignedItem(
                digestId = Random.nextUInt(),
                random = Random.nextBytes(16),
                elementIdentifier = it.elementId,
                elementValue = ElementValue.of(RegisteredValue(uuid4().toString(), 1), RegisteredValue.serializer()),
            )
            val serialized = coseCompliantSerializer
                .encodeToByteArray(IssuerSignedItem.serializer(), item)

            val parsed = coseCompliantSerializer.decodeFromByteArray(IssuerSignedItem.serializer(), serialized)

            parsed shouldBe item
        }

        listOf(
            //                                   uint(1) in 8 bytes, not preferred
            "a value in a non-preferred encoding" to "1b0000000000000001",
            //                                   tag(55799) [_ "a", tag(65535) h'01']
            "a value with tags unknown to VC-K" to "d9d9f79f6161d9ffff4101ff",
        ).forEach { (name, valueHex) ->
            test("$name is decoded and encoded again byte for byte") {
                val serialized = cborMap(
                    cbor(PROP_DIGEST_ID) to cbor(1L),
                    cbor(PROP_RANDOM) to cbor(Random.nextBytes(16)),
                    cbor(PROP_ELEMENT_ID) to cbor(it.elementId),
                    cbor(PROP_ELEMENT_VALUE) to valueHex.hexToByteArray(),
                )

                val parsed = coseCompliantSerializer
                    .decodeFromByteArray(IssuerSignedItem.serializer(), serialized)

                parsed.elementValue.encoded.toHexString() shouldBe valueHex
                coseCompliantSerializer
                    .encodeToByteArray(IssuerSignedItem.serializer(), parsed)
                    .shouldBe(serialized)
            }
        }

        test("a digestID up to the largest UInt is an unsigned integer") {
            val item = IssuerSignedItem(UInt.MAX_VALUE, Random.nextBytes(16), it.elementId, ElementValue.integer(1L))

            val serialized = coseCompliantSerializer.encodeToHexString(IssuerSignedItem.serializer(), item)

            //                                         uint(4294967295)
            serialized shouldContain "digestID".toHex() + "1affffffff"
            coseCompliantSerializer.decodeFromHexString(IssuerSignedItem.serializer(), serialized) shouldBe item
        }

        test("a negative digestID is rejected") {
            val serialized = cborMap(
                cbor(PROP_DIGEST_ID) to cbor(-1),
                cbor(PROP_RANDOM) to cbor(Random.nextBytes(16)),
                cbor(PROP_ELEMENT_ID) to cbor(it.elementId),
                cbor(PROP_ELEMENT_VALUE) to cbor(1),
            )

            val result = catchingUnwrapped {
                coseCompliantSerializer.decodeFromByteArray(IssuerSignedItem.serializer(), serialized)
            }

            result.exceptionOrNull().shouldBeInstanceOf<SerializationException>()
        }

        test("a digestID beyond UInt is rejected, not truncated") {
            val serialized = cborMap(
                //                     uint(4294967296)
                cbor(PROP_DIGEST_ID) to "1b0000000100000000".hexToByteArray(),
                cbor(PROP_RANDOM) to cbor(Random.nextBytes(16)),
                cbor(PROP_ELEMENT_ID) to cbor(it.elementId),
                cbor(PROP_ELEMENT_VALUE) to cbor(1),
            )

            val result = catchingUnwrapped {
                coseCompliantSerializer.decodeFromByteArray(IssuerSignedItem.serializer(), serialized)
            }

            result.exceptionOrNull().shouldBeInstanceOf<SerializationException>()
        }

        test("an item without digestID is rejected") {
            val serialized = cborMap(
                cbor(PROP_RANDOM) to cbor(Random.nextBytes(16)),
                cbor(PROP_ELEMENT_ID) to cbor(it.elementId),
                cbor(PROP_ELEMENT_VALUE) to cbor(1),
            )

            val result = catchingUnwrapped {
                coseCompliantSerializer.decodeFromByteArray(IssuerSignedItem.serializer(), serialized)
            }

            result.exceptionOrNull().shouldBeInstanceOf<SerializationException>()
        }

        test("decodeElementValue ignores a tag the serializer does not declare") {
            val item = IssuerSignedItem(
                digestId = 1u,
                random = Random.nextBytes(16),
                elementIdentifier = it.elementId,
                elementValue = ElementValue.text("https://example.com").tagged(32uL),
            )

            val decoded = item.decodeElementValue(String.serializer())

            decoded shouldBe "https://example.com"
        }
    }
}

private fun String.toHex(): String = encodeToByteArray().encodeToString(Base16()).lowercase()

/** A complex element value, a CBOR map. */
@Serializable
internal data class RegisteredValue(
    @SerialName("name") val name: String,
    @SerialName("count") val count: Int,
)

/** An [IssuerSignedItem] with its element value first, which canonical CBOR (RFC 8949, 4.2.1) does not require. */
@Serializable
private class ValueFirstIssuerSignedItem(
    @SerialName("elementValue") val elementValue: RegisteredValue,
    @SerialName("elementIdentifier") val elementIdentifier: String,
    @SerialName("random") val random: ByteArray,
    @SerialName("digestID") val digestId: Long,
)
