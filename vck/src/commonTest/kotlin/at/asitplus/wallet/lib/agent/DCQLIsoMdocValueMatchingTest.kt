package at.asitplus.wallet.lib.agent

import at.asitplus.iso.ElementValue
import at.asitplus.iso.IssuerSignedItem
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.openid.dcql.DCQLQuery
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.LibraryInitializer
import at.asitplus.wallet.lib.agent.DummyCredentialDataProvider.issueIsoMdoc
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023
import at.asitplus.wallet.lib.data.CredentialPresentationRequest
import at.asitplus.wallet.lib.data.CredentialToJsonConverter.toJsonElement
import at.asitplus.wallet.lib.data.CredentialToJsonConverter.toJsonElementOrNull
import at.asitplus.wallet.lib.data.rfc3986.toUri
import at.asitplus.wallet.lib.procedures.dcql.toDcqlClaimValue
import at.asitplus.wallet.mdl.IsoSexEnum
import at.asitplus.wallet.mdl.IsoSexEnumSerializer
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlin.random.Random
import kotlinx.datetime.LocalDate
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.time.Instant

/**
 * OpenID4VP 1.0, 6.3: the CBOR value of an ISO mdoc data element is converted to JSON before it is matched against the
 * `values` of a claims query.
 */
val DCQLIsoMdocValueMatchingTest by matrixSuite {

    "conversion to JSON for matching" - {
        "dates, date-times and byte strings are converted to their string" {
            LocalDate(1990, 1, 1).toJsonElementOrNull() shouldBe JsonPrimitive("1990-01-01")
            Instant.parse("2026-10-22T08:15:30Z").toJsonElementOrNull() shouldBe JsonPrimitive("2026-10-22T08:15:30Z")
            byteArrayOf(-5, -1).toJsonElementOrNull() shouldBe JsonPrimitive("-_8")
        }
        "a type with a registered encoder is converted by it" {
            LibraryInitializer.registerCredentialSerializers(
                jsonValueEncoder = { (it as? RegisteredCode)?.let { JsonPrimitive(it.code) } }
            )
            RegisteredCode(1).toJsonElementOrNull() shouldBe JsonPrimitive(1)
        }
        "a type without an encoding is not converted, instead of being represented by its string" {
            UnknownValue("1").toJsonElementOrNull().shouldBeNull()
            UnknownValue("1").toJsonElement() shouldBe JsonPrimitive("UnknownValue(value=1)")
        }
    }

    "conversion of data elements from their CBOR item (RFC 8949, 6.1)" - {
        fun item(value: CborRaw) = IssuerSignedItem(0u, Random.nextBytes(16), "element", value)

        "the mDL sex is its integer code" {
            val item = item(ElementValue.of(IsoSexEnum.FEMALE, IsoSexEnumSerializer))

            val json = item.toDcqlClaimValue()

            json shouldBe JsonPrimitive(IsoSexEnum.FEMALE.code)
        }
        "a date-time is its text exactly as issued, also with an offset and fractional seconds" {
            val item = item(ElementValue.text("2024-01-01T10:00:00.5+01:00").tagged(0uL))

            val json = item.toDcqlClaimValue()

            json shouldBe JsonPrimitive("2024-01-01T10:00:00.5+01:00")
            json shouldNotBe JsonPrimitive(Instant.parse("2024-01-01T10:00:00.5+01:00").toString())
        }
        "a full-date is its text" {
            val item = item(ElementValue.fullDate(LocalDate(1990, 1, 1)))

            val json = item.toDcqlClaimValue()

            json shouldBe JsonPrimitive("1990-01-01")
        }
        "a byte string is base64url" {
            val item = item(ElementValue.bytes(byteArrayOf(-5, -1)))

            val json = item.toDcqlClaimValue()

            json shouldBe JsonPrimitive("-_8")
        }
        "a map is an object, no longer the base64url of its bytes" {
            val item = item(ElementValue.of(TestCode(1), TestCode.serializer()))

            val json = item.toDcqlClaimValue()

            json shouldBe buildJsonObject { put("code", 1) }
        }
        "a map with an integer key is null, as its conversion is not clearly defined" {
            val item = item(CborRaw.deserialize(byteArrayOf(0xa1.toByte(), 0x01, 0x02)))

            val json = item.toDcqlClaimValue()

            json shouldBe JsonNull
        }
    }

    "values of a stored ISO mdoc" - {
        suspend fun matchesDateOfBirth(expected: String): Boolean {
            val holderKeyMaterial = EphemeralKeyWithoutCert()
            val holder = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKeyMaterial))
            val issuer = IssuerAgent(
                keyMaterial = EphemeralKeyWithSelfSignedCert(),
                identifier = "https://issuer.example.com/".toUri(),
            )
            // issued with date_of_birth 1990-01-01, a full-date (tag 1004)
            holder.storeForTest(issueIsoMdoc(issuer, holderKeyMaterial).toStoreCredentialInput(), holderKeyMaterial)
                .getOrThrow()
            val query = Json.decodeFromString<DCQLQuery>(
                """
                {
                  "credentials": [{
                    "id": "mdoc",
                    "format": "mso_mdoc",
                    "meta": { "doctype_value": "${AtomicAttribute2023.isoDocType}" },
                    "claims": [{
                      "path": ["${AtomicAttribute2023.isoNamespace}", "${AtomicAttribute2023.CLAIM_DATE_OF_BIRTH}"],
                      "values": ["$expected"]
                    }]
                  }]
                }
                """.trimIndent()
            )
            val matching = holder.matchPresentationRequestAgainstCredentialStore(
                CredentialPresentationRequest.DCQLRequest(query)
            ).getOrThrow().shouldBeInstanceOf<at.asitplus.wallet.lib.agent.DCQLMatchingResult<*>>()
            return matching.matchingResult.credentialQueryMatches.values.single().isNotEmpty()
        }

        "a full-date matches its string" {
            matchesDateOfBirth("1990-01-01") shouldBe true
        }
        "a full-date does not match another date" {
            matchesDateOfBirth("1990-01-02") shouldBe false
        }
    }
}

private data class RegisteredCode(val code: Int)

private data class UnknownValue(val value: String)

@Serializable
private data class TestCode(@SerialName("code") val code: Int)
