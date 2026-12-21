package at.asitplus.wallet.lib.data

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
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes

/** [CredentialToJsonConverter] converts the data elements of an ISO mdoc from their CBOR items (RFC 8949, 6.1). */
val CredentialToJsonConverterIsoTest by matrixSuite {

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

@Serializable
private data class TestMap(
    @SerialName("name") val name: String,
    @SerialName("count") val count: Int,
)
