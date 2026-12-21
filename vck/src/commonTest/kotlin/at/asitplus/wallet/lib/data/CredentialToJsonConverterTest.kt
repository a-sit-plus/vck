package at.asitplus.wallet.lib.data

import at.asitplus.catchingUnwrapped
import at.asitplus.iso.ElementValue
import at.asitplus.iso.IssuerSignedItem
import at.asitplus.openid.OidcUserInfo
import at.asitplus.openid.OidcUserInfoExtended
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.CredentialToBeIssued
import at.asitplus.wallet.lib.agent.EphemeralKeyWithSelfSignedCert
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.Issuer
import at.asitplus.wallet.lib.agent.IssuerAgent
import at.asitplus.wallet.lib.agent.SubjectCredentialStore
import at.asitplus.wallet.lib.data.CredentialToJsonConverter.toJsonElement
import at.asitplus.wallet.lib.data.CredentialToJsonConverter.toJsonElementOrNull
import at.asitplus.wallet.lib.data.rfc3986.toUri
import at.asitplus.wallet.mdl.DrivingPrivilege
import at.asitplus.wallet.mdl.DrivingPrivilegeCode
import at.asitplus.wallet.mdl.IsoSexEnum
import at.asitplus.wallet.mdl.IsoSexEnumSerializer
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.datetime.LocalDate
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ArraySerializer
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

val CredentialToJsonConverterTest by matrixSuite {

    "values, e.g. of SD-JWT claims" - {
        "dates, date-times and byte strings are converted to their string" {
            val values = listOf(LocalDate(1990, 1, 1), Instant.parse("2026-10-22T08:15:30Z"), byteArrayOf(-5, -1))

            val json = values.map { it.toJsonElementOrNull() }

            json shouldBe listOf(
                JsonPrimitive("1990-01-01"),
                JsonPrimitive("2026-10-22T08:15:30Z"),
                JsonPrimitive("-_8"),
            )
        }
        "a type without an encoding is not converted, instead of being represented by its string" {
            val value = UnknownValue("1")

            val json = value.toJsonElementOrNull()
            val result = catchingUnwrapped { value.toJsonElement() }

            json shouldBe null
            result.exceptionOrNull().shouldBeInstanceOf<IllegalArgumentException>()
        }
        "a collection with an item of a type without an encoding is not converted" {
            val value = listOf("a", UnknownValue("1"))

            val result = catchingUnwrapped { value.toJsonElement() }

            result.exceptionOrNull().shouldBeInstanceOf<IllegalArgumentException>()
        }
    }

    /* The data elements of an ISO mdoc are converted from their CBOR items (RFC 8949, 6.1). */

    suspend fun storeEntryWith(vararg values: Pair<String, CborRaw>) =
        IssuerAgent(
            keyMaterial = EphemeralKeyWithSelfSignedCert(),
            identifier = "https://issuer.example.com/".toUri(),
        ).issueCredential(
            CredentialToBeIssued.Iso(
                issuerSignedItems = values.mapIndexed { index, value ->
                    IssuerSignedItem(index.toUInt(), Random.nextBytes(16), value.first, value.second)
                },
                expiration = Clock.System.now() + 1.minutes,
                scheme = ConstantIndex.AtomicAttribute2023,
                subjectPublicKey = EphemeralKeyWithoutCert().publicKey,
                userInfo = OidcUserInfoExtended.fromOidcUserInfo(OidcUserInfo("subject")).getOrThrow(),
            )
        ).getOrThrow().shouldBeInstanceOf<Issuer.IssuedCredential.Iso>().let {
            SubjectCredentialStore.StoreEntry.Iso(it.issuerSigned, schemeIdentifier = it.scheme.isoDocType!!)
        }

    "values become JSON by their CBOR type, a map an object" {
        val entry = storeEntryWith(
            "text" to ElementValue.text("Susanne"),
            "date" to ElementValue.fullDate(LocalDate(1990, 1, 1)),
            "sex" to ElementValue.of(IsoSexEnum.FEMALE, IsoSexEnumSerializer),
            "map" to ElementValue.of(TestMap("a", 1), TestMap.serializer()),
        )

        val json = CredentialToJsonConverter.toJsonElement(entry)

        json.jsonObject[ConstantIndex.AtomicAttribute2023.isoNamespace] shouldBe buildJsonObject {
            put("text", "Susanne")
            put("date", "1990-01-01")
            put("sex", IsoSexEnum.FEMALE.code)
            put("map", buildJsonObject {
                put("name", "a")
                put("count", 1)
            })
        }
    }

    "driving privileges become the same JSON as their former JSON encoder wrote" {
        val privileges = arrayOf(
            DrivingPrivilege(
                vehicleCategoryCode = "A",
                issueDate = LocalDate(2018, 8, 9),
                expiryDate = LocalDate(2024, 10, 20),
                codes = arrayOf(DrivingPrivilegeCode(code = "B", sign = "<=", value = "3")),
            ),
            DrivingPrivilege(vehicleCategoryCode = "B"),
        )
        val entry = storeEntryWith(
            "driving_privileges" to ElementValue.of(privileges, ArraySerializer(DrivingPrivilege.serializer())),
        )

        val json = CredentialToJsonConverter.toJsonElement(entry)

        json.jsonObject[ConstantIndex.AtomicAttribute2023.isoNamespace]!!.jsonObject["driving_privileges"] shouldBe
                JsonArray(privileges.map { joseCompliantSerializer.encodeToJsonElement(it) })
    }
}

private data class UnknownValue(val value: String)

@Serializable
private data class TestMap(
    @SerialName("name") val name: String,
    @SerialName("count") val count: Int,
)
