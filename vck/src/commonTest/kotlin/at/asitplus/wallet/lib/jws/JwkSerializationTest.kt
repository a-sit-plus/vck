package at.asitplus.wallet.lib.jws

import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.signum.indispensable.josef.JwkCurve
import at.asitplus.signum.indispensable.josef.JwkType
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import com.benasher44.uuid.uuid4
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain

val JwkSerializationTest by matrixSuite {

    "Serialization contains P-256 as curve name" {
        val kid = uuid4().toString()
        val jwk = JsonWebKey(
            type = JwkType.EC,
            curve = JwkCurve.P256,
            keyId = kid
        )

        val serialized = joseCompliantSerializer.encodeToString(jwk)

        serialized shouldContain """"$P_256""""
        serialized shouldContain """"$kid""""
    }

    "Deserialization is correct" {
        val kid = uuid4().toString()
        val serialized = """{"kty": "EC", "crv": "$P_256", "kid": "$kid"}"""

        val parsed = joseCompliantSerializer.decodeFromString<JsonWebKey>(serialized)

        parsed.type shouldBe JwkType.EC
        parsed.curve shouldBe JwkCurve.P256
        parsed.keyId shouldBe kid
    }

    "Deserialization with unknown curve does not fail, but keeps it as unknown curve" {
        val kid = uuid4().toString()
        val serialized = """{"kty": "EC", "crv": "P-111", "kid": "$kid"}"""

        val parsed = joseCompliantSerializer.decodeFromString<JsonWebKey>(serialized)

        parsed.type shouldBe JwkType.EC
        parsed.curve shouldBe JwkCurve.UNKNOWN("P-111")
        parsed.keyId shouldBe kid
    }

}

/** The JWK name of [JwkCurve.P256], see RFC 7518, 6.2.1.1. */
private const val P_256 = "P-256"
