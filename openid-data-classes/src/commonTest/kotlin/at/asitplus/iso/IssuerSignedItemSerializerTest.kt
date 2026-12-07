package at.asitplus.iso

import at.asitplus.iso.IssuerSignedItem.Companion.PROP_DIGEST_ID
import at.asitplus.iso.IssuerSignedItem.Companion.PROP_ELEMENT_ID
import at.asitplus.iso.IssuerSignedItem.Companion.PROP_ELEMENT_VALUE
import at.asitplus.iso.IssuerSignedItem.Companion.PROP_RANDOM
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.data.LocalDateOrInstant
import at.asitplus.wallet.lib.data.LocalDateOrInstantSerializer
import com.benasher44.uuid.uuid4
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import io.matthewnelson.encoding.base16.Base16
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.datetime.LocalDate
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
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
            val namespace = uuid4().toString()
            val elementId = uuid4().toString()
        }
    } - {

        test("serialization with String (unregistered)") {
            val item = IssuerSignedItem(
                digestId = Random.nextUInt(),
                random = Random.nextBytes(16),
                elementIdentifier = it.elementId,
                elementValue = uuid4().toString(),
            )
            val serialized = coseCompliantSerializer
                .encodeToHexString(IssuerSignedItemSerializer(it.namespace, it.elementId), item)
                .uppercase()
                .shouldNotContain("d903ec")
                .shouldNotBeNull()

            coseCompliantSerializer
                .decodeFromHexString(IssuerSignedItemSerializer(it.namespace, it.elementId), serialized)
                .shouldBe(item)
        }

        test("serialization with Long (unregistered)") {
            val item = IssuerSignedItem(
                digestId = Random.nextUInt(),
                random = Random.nextBytes(16),
                elementIdentifier = it.elementId,
                elementValue = Random.nextLong(),
            )
            val serialized = coseCompliantSerializer
                .encodeToHexString(IssuerSignedItemSerializer(it.namespace, it.elementId), item)
                .uppercase()
                .shouldNotContain("d903ec")
                .shouldNotBeNull()

            coseCompliantSerializer
                .decodeFromHexString(IssuerSignedItemSerializer(it.namespace, it.elementId), serialized)
                .shouldBe(item)
        }

        test("serialization with Boolean (unregistered)") {
            val item = IssuerSignedItem(
                digestId = Random.nextUInt(),
                random = Random.nextBytes(16),
                elementIdentifier = it.elementId,
                elementValue = Random.nextBoolean(),
            )
            val serialized = coseCompliantSerializer
                .encodeToHexString(IssuerSignedItemSerializer(it.namespace, it.elementId), item)
                .uppercase()
                .shouldNotContain("d903ec")
                .shouldNotBeNull()

            coseCompliantSerializer
                .decodeFromHexString(IssuerSignedItemSerializer(it.namespace, it.elementId), serialized)
                .shouldBe(item)
        }

        test("serialization with Instant (registered)") {
            CborCredentialSerializer.register(mapOf(it.elementId to Instant.serializer()), it.namespace)
            val item = IssuerSignedItem(
                digestId = Random.nextUInt(),
                random = Random.nextBytes(16),
                elementIdentifier = it.elementId,
                elementValue = Clock.System.now(),
            )

            val serialized = coseCompliantSerializer
                .encodeToHexString(IssuerSignedItemSerializer(it.namespace, it.elementId), item)
                .shouldContain(
                    //                     tag(0)  text(...)
                    "elementValue".toHex() + "c0" + "78"
                ).shouldNotBeNull()

            coseCompliantSerializer
                .decodeFromHexString(IssuerSignedItemSerializer(it.namespace, it.elementId), serialized)
                .shouldBe(item)
        }

        test("serialization with Instant (unregistered), tagged as a date-time") {
            val item = IssuerSignedItem(
                digestId = Random.nextUInt(),
                random = Random.nextBytes(16),
                elementIdentifier = it.elementId,
                elementValue = Clock.System.now(),
            )

            val serialized = coseCompliantSerializer
                .encodeToHexString(IssuerSignedItemSerializer(it.namespace, it.elementId), item)
            val parsed = coseCompliantSerializer
                .decodeFromHexString(IssuerSignedItemSerializer(it.namespace, it.elementId), serialized)

            //                                                   tag(0)  text(...)
            serialized shouldContain "elementValue".toHex() + "c0" + "78"
            parsed shouldBe item
        }

        test("serialization with LocalDate (unregistered), tagged as a full-date") {
            val item = IssuerSignedItem(
                digestId = Random.nextUInt(),
                random = Random.nextBytes(16),
                elementIdentifier = it.elementId,
                elementValue = LocalDate(1990, 1, 1),
            )

            val serialized = coseCompliantSerializer
                .encodeToHexString(IssuerSignedItemSerializer(it.namespace, it.elementId), item)
            val parsed = coseCompliantSerializer
                .decodeFromHexString(IssuerSignedItemSerializer(it.namespace, it.elementId), serialized)

            //                                                   tag(1004)  text(10)
            serialized shouldContain "elementValue".toHex() + "d903ec" + "6a"
            parsed shouldBe item
        }

        test("serialization with LocalDateOrInstant (registered), tagged by the type of its date") {
            CborCredentialSerializer.register(mapOf(it.elementId to LocalDateOrInstantSerializer), it.namespace)
            val item = IssuerSignedItem(
                digestId = Random.nextUInt(),
                random = Random.nextBytes(16),
                elementIdentifier = it.elementId,
                elementValue = LocalDateOrInstant.LocalDate(LocalDate(1990, 1, 1)),
            )

            val serialized = coseCompliantSerializer
                .encodeToHexString(IssuerSignedItemSerializer(it.namespace, it.elementId), item)
            val parsed = coseCompliantSerializer
                .decodeFromHexString(IssuerSignedItemSerializer(it.namespace, it.elementId), serialized)

            //                                                   tag(1004)  text(10)
            serialized shouldContain "elementValue".toHex() + "d903ec" + "6a"
            parsed shouldBe item
        }

        test("deserialization keeps an untagged date (unregistered) as a String, as only a tag makes it a date") {
            val serialized = cborMap(
                cbor(PROP_DIGEST_ID) to cbor(1L),
                cbor(PROP_RANDOM) to cbor(Random.nextBytes(16)),
                cbor(PROP_ELEMENT_ID) to cbor(it.elementId),
                cbor(PROP_ELEMENT_VALUE) to cbor("1990-01-01"),
            )

            val parsed = coseCompliantSerializer
                .decodeFromByteArray(IssuerSignedItemSerializer(it.namespace, it.elementId), serialized)

            parsed.elementValue shouldBe "1990-01-01"
        }

        test("serialization with LocalDate (registered)") {
            CborCredentialSerializer.register(mapOf(it.elementId to LocalDate.serializer()), it.namespace)
            val item = IssuerSignedItem(
                digestId = Random.nextUInt(),
                random = Random.nextBytes(16),
                elementIdentifier = it.elementId,
                elementValue = LocalDate.fromEpochDays(Random.nextInt(32768))
            )

            val serialized = coseCompliantSerializer
                .encodeToHexString(IssuerSignedItemSerializer(it.namespace, it.elementId), item)
                .shouldContain(
                    //                      tag(1004)  text(10)
                    "elementValue".toHex() + "d903ec" + "6a"
                ).shouldNotBeNull()

            coseCompliantSerializer
                .decodeFromHexString(IssuerSignedItemSerializer(it.namespace, it.elementId), serialized)
                .shouldBe(item)
        }

        test("deserialization with a registered value before its element identifier") {
            CborCredentialSerializer.register(mapOf(it.elementId to RegisteredValue.serializer()), it.namespace)
            val value = RegisteredValue(name = uuid4().toString(), count = Random.nextInt())
            val random = Random.nextBytes(16)
            val digestId = Random.nextUInt()
            val serialized = coseCompliantSerializer.encodeToByteArray(
                ValueFirstIssuerSignedItem.serializer(),
                ValueFirstIssuerSignedItem(value, it.elementId, random, digestId.toLong()),
            )

            val parsed = coseCompliantSerializer.decodeFromByteArray(IssuerSignedItemSerializer(it.namespace, ""), serialized)

            parsed shouldBe IssuerSignedItem(digestId, random, it.elementId, value)
        }
    }
}

private fun String.toHex(): String = encodeToByteArray().encodeToString(Base16()).lowercase()

/** A complex element value, to register in [CborCredentialSerializer]. */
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
