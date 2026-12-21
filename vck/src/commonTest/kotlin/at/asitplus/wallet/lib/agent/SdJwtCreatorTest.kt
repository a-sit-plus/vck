package at.asitplus.wallet.lib.agent

import at.asitplus.catchingUnwrapped
import at.asitplus.openid.OpenId4VciClaimsPathPointer
import at.asitplus.openid.OpenId4VciClaimsPathPointerSegmentIndex
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.SdJwtCreator.toSdJsonObject
import at.asitplus.wallet.lib.data.CredentialToJsonConverter.toJsonElement
import at.asitplus.wallet.eupidsdjwt.PlaceOfBirthSdJwt
import at.asitplus.wallet.lib.data.SdJwtConstants
import at.asitplus.wallet.lib.jws.JwsContentTypeConstants
import at.asitplus.wallet.lib.jws.JwsHeaderNone
import at.asitplus.wallet.lib.jws.SdJwtSigned
import at.asitplus.wallet.lib.jws.SignJwt
import com.benasher44.uuid.uuid4
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldBeSingleton
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject

val SdJwtCreatorTest by matrixSuite {

    "name can be selectively disclosed" {
        listOfClaims("name").toSdJsonObject(RandomSource.Default).apply {
            second.shouldHaveSize(1)
            first["_sd"]!!.jsonArray shouldHaveSize 1
            first["_sd_alg"] shouldBe SdJwtConstants.SHA_256.toJsonElement()
            first["name"] shouldBe null
        }
    }

    "digest can be specified" {
        listOfClaims("name").toSdJsonObject(RandomSource.Default, Digest.SHA384).apply {
            second.shouldHaveSize(1)
            first["_sd"]!!.jsonArray shouldHaveSize 1
            first["_sd_alg"] shouldBe SdJwtConstants.SHA_384.toJsonElement()
            first["name"] shouldBe null
        }
    }

    "issuer MUST be included in SD-JWT, i.e. can not be selectively disclosed" {
        listOfClaims("name", "iss").toSdJsonObject(RandomSource.Default).apply {
            second.shouldHaveSize(1)
            first["_sd"]!!.jsonArray shouldHaveSize 1
            first["name"] shouldBe null
            first["iss"] shouldNotBe null
        }
    }

    "SD-JWT VC claims that must not be selectively disclosed are included in clear" {
        listOfClaims("nbf", "exp", "cnf", "vct", "vct#integrity", "status").toSdJsonObject(RandomSource.Default).apply {
            second.shouldHaveSize(0)
            first["_sd"] shouldBe null
            first["nbf"] shouldNotBe null
            first["exp"] shouldNotBe null
            first["cnf"] shouldNotBe null
            first["vct"] shouldNotBe null
            first["vct#integrity"] shouldNotBe null
            first["status"] shouldNotBe null
        }
    }

    "reserved SD-JWT claim names are disallowed" {
        listOfClaims("_sd", "_sd_alg", "...").toSdJsonObject(RandomSource.Default).apply {
            second.shouldHaveSize(0)
            first["_sd"] shouldBe null
            first["..."] shouldBe null
        }
    }

    "nested structures with sd elements are added to the top level" {
        listOf(
            ClaimToBeIssued("outer", uuid4().toString(), true),
            ClaimToBeIssued("nested", listOf(ClaimToBeIssued("inner", uuid4().toString(), true)), false)
        ).toSdJsonObject().apply {
            second.shouldHaveSize(2)
            first["nested"].shouldNotBeNull().jsonObject["_sd"] shouldNotBe null
            signDecodeReconstruct().apply {
                this["outer"].shouldBeInstanceOf<JsonPrimitive>()
                this["nested"].shouldBeInstanceOf<JsonObject>().apply {
                    entries.shouldHaveSize(1)
                    this["inner"].shouldBeInstanceOf<JsonPrimitive>()
                }
            }
        }
    }

    "nested structures with elements are added to the top level" {
        listOf(
            ClaimToBeIssued("outer", uuid4().toString(), true),
            ClaimToBeIssued("nested", listOf(ClaimToBeIssued("inner", uuid4().toString(), false)), false)
        ).toSdJsonObject().apply {
            second.shouldHaveSize(1)
            first["nested"].shouldNotBeNull().jsonObject["_sd"] shouldBe null
            signDecodeReconstruct().apply {
                this["outer"].shouldBeInstanceOf<JsonPrimitive>()
                this["nested"].shouldBeInstanceOf<JsonObject>().apply {
                    entries.shouldHaveSize(1)
                    this["inner"].shouldBeInstanceOf<JsonPrimitive>()
                }
            }
        }
    }

    "nested sd structures with inner sd elements are not added to the top level" {
        listOf(
            ClaimToBeIssued("outer", uuid4().toString(), true),
            ClaimToBeIssued("nested", listOf(ClaimToBeIssued("inner", uuid4().toString(), true)), true)
        ).toSdJsonObject().apply {
            second.shouldHaveSize(3)
            first["nested"] shouldBe null
            signDecodeReconstruct().apply {
                this["outer"].shouldBeInstanceOf<JsonPrimitive>()
                this["nested"].shouldBeInstanceOf<JsonObject>().apply {
                    entries.shouldHaveSize(1)
                    this["inner"].shouldBeInstanceOf<JsonPrimitive>()
                }
            }
        }
    }

    "nested sd structures with inner elements are not added to the top level" {
        listOf(
            ClaimToBeIssued("outer", uuid4().toString(), true),
            ClaimToBeIssued("nested", listOf(ClaimToBeIssued("inner", uuid4().toString(), false)), true)
        ).toSdJsonObject().apply {
            second.shouldHaveSize(2)
            first["nested"] shouldBe null
            signDecodeReconstruct().apply {
                this["outer"].shouldBeInstanceOf<JsonPrimitive>()
                this["nested"].shouldBeInstanceOf<JsonObject>().apply {
                    entries.shouldHaveSize(1)
                    this["inner"].shouldBeInstanceOf<JsonPrimitive>()
                }
            }
        }
    }

    "array not selectively disclosable, but elements within" {
        listOf(
            ClaimToBeIssued(
                "array", listOf(
                    ClaimToBeIssuedArrayElement("1", false),
                    ClaimToBeIssuedArrayElement("2", true)
                ), false
            )
        ).toSdJsonObject().apply {
            second.shouldHaveSize(1)
            first["array"].shouldBeInstanceOf<JsonArray>().apply {
                shouldHaveSize(2)
                first() shouldBe JsonPrimitive("1")
                get(1).shouldBeInstanceOf<JsonObject>().apply {
                    entries.shouldBeSingleton()
                    get("...").shouldNotBeNull()
                }
            }
            signDecodeReconstruct().apply {
                this["array"].shouldBeInstanceOf<JsonArray>().apply {
                    shouldHaveSize(2)
                    get(0) shouldBe JsonPrimitive("1")
                    get(1) shouldBe JsonPrimitive("2")
                }
            }
        }
    }

    "claim name containing a dot is NOT nested - stored flat with literal dot key" {
        listOf(ClaimToBeIssued("foo.bar", "value", true)).toSdJsonObject(RandomSource.Default).apply {
            second.shouldHaveSize(1)
            first["_sd"]!!.jsonArray shouldHaveSize 1
            first["foo"] shouldBe null
            signDecodeReconstruct().apply {
                this["foo"] shouldBe null
                this["foo.bar"].shouldBeInstanceOf<JsonPrimitive>().content shouldBe "value"
            }
        }
    }

    "OpenID4VCI claim path creates nested claims" {
        listOf(ClaimToBeIssued(OpenId4VciClaimsPathPointer("address", "region"), "Vienna"))
            .toSdJsonObject(RandomSource.Default).signDecodeReconstruct().apply {
                this["address"].shouldBeInstanceOf<JsonObject>()["region"]
                    .shouldBeInstanceOf<JsonPrimitive>().content shouldBe "Vienna"
            }
    }

    "OpenID4VCI claim path preserves literal dots and disclosure setting" {
        ClaimToBeIssued(
            OpenId4VciClaimsPathPointer("person", "address", "region"),
            "Vienna",
            selectivelyDisclosable = false,
        ) shouldBe ClaimToBeIssued(
            "person",
            listOf(
                ClaimToBeIssued(
                    "address",
                    listOf(ClaimToBeIssued("region", "Vienna", selectivelyDisclosable = false)),
                    selectivelyDisclosable = false,
                )
            ),
            selectivelyDisclosable = false,
        )
        ClaimToBeIssued(OpenId4VciClaimsPathPointer("address.region"), "Vienna") shouldBe
                ClaimToBeIssued("address.region", "Vienna")
    }

    "OpenID4VCI claim path rejects array selectors" {
        listOf(
            OpenId4VciClaimsPathPointer(OpenId4VciClaimsPathPointerSegmentIndex(0u)),
            OpenId4VciClaimsPathPointer(segment = null),
        ).forEach {
            shouldThrow<IllegalArgumentException> {
                ClaimToBeIssued(it, "value")
            }
        }
        shouldThrow<IllegalArgumentException> {
            ClaimToBeIssued.fromPath(emptyList(), "value")
        }
    }

    test("array selectively disclosable, and elements within too") {
        listOf(
            ClaimToBeIssued(
                "array", listOf(
                    ClaimToBeIssuedArrayElement("1", true),
                    ClaimToBeIssuedArrayElement("2", true)
                ), true
            )
        ).toSdJsonObject().apply {
            second.shouldHaveSize(3)
            first["array"] shouldBe null

            signDecodeReconstruct().apply {
                this["array"].shouldBeInstanceOf<JsonArray>().apply {
                    shouldHaveSize(2)
                    get(0) shouldBe JsonPrimitive("1")
                    get(1) shouldBe JsonPrimitive("2")
                }
            }
        }
    }

    "mixing ClaimToBeIssued and ClaimToBeIssuedArrayElement in one collection throws" {
        shouldThrow<IllegalArgumentException> {
            listOf(
                ClaimToBeIssued(
                    "mixed", listOf(
                        ClaimToBeIssued("a", "1"),
                        ClaimToBeIssuedArrayElement("2")
                    )
                )
            ).toSdJsonObject()
        }
    }

    "a claim of a custom type built with ClaimToBeIssued.of is disclosed as its JSON object" {
        val placeOfBirth = PlaceOfBirthSdJwt(country = "AT", locality = "Graz")
        val claims = listOf(ClaimToBeIssued.of("place_of_birth", placeOfBirth, PlaceOfBirthSdJwt.serializer()))

        val sdJsonObject = claims.toSdJsonObject()

        sdJsonObject.signDecodeReconstruct()["place_of_birth"] shouldBe buildJsonObject {
            put("country", "AT")
            put("locality", "Graz")
        }
    }

    "an array element of a custom type built with ClaimToBeIssuedArrayElement.of is disclosed as its JSON object" {
        val placeOfBirth = PlaceOfBirthSdJwt(country = "AT")
        val claims = listOf(
            ClaimToBeIssued(
                "places",
                listOf(ClaimToBeIssuedArrayElement.of(placeOfBirth, PlaceOfBirthSdJwt.serializer())),
                false
            )
        )

        val sdJsonObject = claims.toSdJsonObject()

        sdJsonObject.signDecodeReconstruct()["places"] shouldBe JsonArray(listOf(buildJsonObject { put("country", "AT") }))
    }

    "a claim of a type without a JSON encoding fails, instead of being disclosed as its string" {
        val claims = listOf(ClaimToBeIssued("place_of_birth", PlaceOfBirthSdJwt(country = "AT")))

        val result = catchingUnwrapped { claims.toSdJsonObject() }

        result.exceptionOrNull().shouldBeInstanceOf<IllegalArgumentException>()
    }

    "empty claims list produces valid SD-JWT with only _sd_alg and no _sd array" {
        emptyList<ClaimToBeIssued>().toSdJsonObject(RandomSource.Default).apply {
            second.shouldHaveSize(0)
            first["_sd"] shouldBe null
            first["_sd_alg"] shouldBe SdJwtConstants.SHA_256.toJsonElement()
        }
    }

    "SD-JWT with flat dot-key claim survives serialize/parse round-trip" {
        val (sdJsonObject, disclosures) = listOf(
            ClaimToBeIssued("foo.bar", "value", true)
        ).toSdJsonObject(RandomSource.Default)

        val jws = SignJwt<JsonObject>(EphemeralKeyWithoutCert(), JwsHeaderNone())(
            JwsContentTypeConstants.SD_JWT,
            payload = sdJsonObject,
            serializer = JsonObject.serializer()
        ).getOrThrow()

        val serialized = SdJwtSigned.issued(jws.raw, disclosures.toList()).serialize()
        val parsed = SdJwtSigned.parseCatching(serialized).getOrThrow()
        SdJwtDecoded(parsed).reconstructedJsonObject.apply {
            this["foo"] shouldBe null
            this["foo.bar"].shouldBeInstanceOf<JsonPrimitive>().content shouldBe "value"
        }
    }

}

private suspend fun Pair<JsonObject, Collection<String>>.signDecodeReconstruct() = SdJwtDecoded(
    SdJwtSigned.issued(
        SignJwt<JsonObject>(EphemeralKeyWithoutCert(), JwsHeaderNone())(
            JwsContentTypeConstants.SD_JWT,
            payload = first,
            serializer = JsonObject.serializer()
        ).getOrThrow().raw, second.toList()
    )
).reconstructedJsonObject

private fun listOfClaims(vararg claimName: String): List<ClaimToBeIssued> =
    claimName.map { ClaimToBeIssued(it, uuid4().toString(), true) }
