package at.asitplus.wallet.ios

import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.jws.ConfirmationClaim
import at.asitplus.wallet.lib.jws.JwsHeaderNone
import at.asitplus.wallet.lib.jws.JwtPayloadLegacy
import at.asitplus.wallet.lib.jws.SignJwt
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe

val JwsCompactCodecTest by matrixSuite {

    val codec = JwsCompactCodec(JwtPayloadLegacy.serializer())

    test("parses a compact JWT with its payload") {
        val key = EphemeralKeyWithoutCert()
        val jwt = SignJwt<JwtPayloadLegacy>(key, JwsHeaderNone())(
            type = "oauth-client-attestation+jwt",
            payload = JwtPayloadLegacy(
                issuer = "https://wallet-provider.example",
                confirmationClaim = ConfirmationClaim(jsonWebKey = key.jsonWebKey),
            ),
            serializer = JwtPayloadLegacy.serializer(),
        ).getOrThrow()

        val parsed = codec.decodeFromString(jwt.raw.toString())

        parsed.payload.issuer shouldBe "https://wallet-provider.example"
        parsed.payload.confirmationClaim?.jsonWebKey?.jwkThumbprint shouldBe key.jsonWebKey.jwkThumbprint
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
