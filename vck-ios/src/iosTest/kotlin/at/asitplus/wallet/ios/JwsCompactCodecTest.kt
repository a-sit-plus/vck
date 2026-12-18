package at.asitplus.wallet.ios

import at.asitplus.openid.truncateToSeconds
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.jws.ConfirmationClaim
import at.asitplus.wallet.lib.jws.JwsHeaderNone
import at.asitplus.wallet.lib.jws.JwtPayloadClientAttestation
import at.asitplus.wallet.lib.jws.SignJwt
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes

val JwsCompactCodecTest by matrixSuite {

    val codec = JwsCompactCodec(JwtPayloadClientAttestation.serializer())

    test("parses a compact JWT with its payload") {
        val key = EphemeralKeyWithoutCert()
        val jwt = SignJwt<JwtPayloadClientAttestation>(key, JwsHeaderNone())(
            type = "oauth-client-attestation+jwt",
            payload = JwtPayloadClientAttestation(
                subject = "https://wallet.example",
                expiration = Clock.System.now().truncateToSeconds() + 1.minutes,
                confirmationClaim = ConfirmationClaim(jsonWebKey = key.jsonWebKey),
            ),
            serializer = JwtPayloadClientAttestation.serializer(),
        ).getOrThrow()

        val parsed = codec.decodeFromString(jwt.raw.toString())

        parsed.payload.subject shouldBe "https://wallet.example"
        parsed.payload.confirmationClaim.jsonWebKey?.jwkThumbprint shouldBe key.jsonWebKey.jwkThumbprint
        codec.encodeToString(parsed) shouldBe jwt.raw.toString()
    }

    test("rejects malformed compact JWTs") {
        val malformed = "not-a-jwt"

        shouldThrow<IllegalArgumentException> { codec.decodeFromString(malformed) }
    }

    test("rejects payloads that are not JSON") {
        val notJson = "eyJhbGciOiJub25lIn0.bm90LWpzb24.AA" // {"alg":"none"}.not-json

        shouldThrow<IllegalArgumentException> { codec.decodeFromString(notJson) }
    }
}
