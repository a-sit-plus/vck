package at.asitplus.wallet.lib.jws

import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.ktor.http.HttpMethod
import io.ktor.http.Url
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlin.time.Instant

/**
 * The wire form of the use-case claims of `at.asitplus.wallet.lib.jws`: typed claims keep the form of their
 * specification, and a payload lacking a REQUIRED claim does not decode.
 */
val JwtPayloadSerializationTest by matrixSuite {

    "DPoP proof writes htm and htu as strings (RFC 9449, 4.2)" {
        val payload = JwtPayloadDpop(
            jwtId = "jti",
            httpMethod = HttpMethod.Post,
            httpTargetUrl = Url("https://server.example.com/token"),
            issuedAt = Instant.fromEpochSeconds(1562262616),
        )

        val json = joseCompliantSerializer.encodeToJsonElement(JwtPayloadDpop.serializer(), payload).jsonObject

        json["htm"] shouldBe JsonPrimitive("POST")
        json["htu"] shouldBe JsonPrimitive("https://server.example.com/token")
        joseCompliantSerializer.decodeFromJsonElement(JwtPayloadDpop.serializer(), json) shouldBe payload
    }

    "DPoP proof target URI is written without query and fragment (RFC 9449, 4.2)" {
        val url = Url("https://server.example.com/resource?query=value#fragment")

        val targetUri = JwtPayloadDpop.httpTargetUri(url)

        targetUri.toString() shouldBe "https://server.example.com/resource"
    }

    "DPoP proof without jti does not decode (RFC 9449, 4.2)" {
        val json = """{"htm":"POST","htu":"https://server.example.com/token","iat":1562262616}"""

        shouldThrow<SerializationException> {
            joseCompliantSerializer.decodeFromString(JwtPayloadDpop.serializer(), json)
        }
    }

    "verifier attestation without iss does not decode (OpenID4VP 1.0, 12)" {
        val json = """{"sub":"client","exp":1562262616,"cnf":{"jkt":"thumbprint"}}"""

        shouldThrow<SerializationException> {
            joseCompliantSerializer.decodeFromString(JwtPayloadVerifierAttestation.serializer(), json)
        }
    }

    "key attestation reads status (OpenID4VCI 1.0, D.1)" {
        val json = """{"attested_keys":[],"iat":1562262616,"status":{"status_list":{"idx":1,"uri":"https://a.b"}}}"""

        val payload = joseCompliantSerializer.decodeFromString(JwtPayloadKeyAttestation.serializer(), json)

        payload.status?.get("status_list")?.jsonObject?.get("idx") shouldBe JsonPrimitive(1)
    }
}
