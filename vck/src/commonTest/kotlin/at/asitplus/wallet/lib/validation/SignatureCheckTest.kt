package at.asitplus.wallet.lib.validation

import at.asitplus.catchingUnwrapped
import at.asitplus.iso.CoseHeaderMdoc
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.io.Base64UrlStrict
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.JwsSigner
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.josef.toJwsAlgorithm
import at.asitplus.signum.indispensable.josef.typed
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.EphemeralKeyWithSelfSignedCert
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.cbor.CoseHeaderIdentifierFun
import at.asitplus.wallet.lib.cbor.CoseKeyReference
import at.asitplus.wallet.lib.cbor.SignCose
import at.asitplus.wallet.lib.jws.JwsHeaderModifierFun
import at.asitplus.wallet.lib.jws.JwsHeaderNone
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import at.asitplus.wallet.lib.jws.SignJwtExt
import at.asitplus.wallet.lib.jws.jwsCompactSignedByHand
import at.asitplus.wallet.lib.jws.toJsonObject
import at.asitplus.wallet.lib.validation.CheckOutcome.Failed
import at.asitplus.wallet.lib.validation.CheckOutcome.Passed
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

private val payload = JsonObject(mapOf("iss" to JsonPrimitive("https://issuer.example.com")))

/** Signs with [signer], letting [header] set the header the way the test needs it. */
private suspend fun jws(
    signer: KeyMaterial,
    header: suspend (JwsHeaderRfc7515) -> JwsHeaderRfc7515,
): JwsCompact<JwsHeaderRfc7515, JsonObject> =
    SignJwtExt<JwsHeaderRfc7515, JsonObject>(signer, JwsHeaderNone(), JwsHeaderRfc7515)
        .invoke(null, payload, JsonObject.serializer(), JwsHeaderModifierFun { header(it) }).getOrThrow()

/**
 * Signs [header] with [signer] by hand, for headers [JwsSigner] refuses to sign, e.g. with a `jwk` of another key, or
 * with a `crit`.
 */
private suspend fun jwsSignedByHand(
    signer: KeyMaterial,
    header: JsonObject,
): JwsCompact<JwsHeaderRfc7515, JsonObject> = jwsCompactSignedByHand(
    header = header,
    payload = joseCompliantSerializer.encodeToString(JsonObject.serializer(), payload).encodeToByteArray(),
    signer = signer,
).typed<JwsHeaderRfc7515, JsonObject>()

private fun KeyMaterial.header() = JwsHeaderRfc7515(algorithm = signatureAlgorithm.toJwsAlgorithm())

private suspend fun KeyMaterial.chain() = listOf(getCertificate().shouldNotBeNull())

/** Signs with [signer], referencing the key by what [protectedKey] and [unprotectedKey] return. */
private suspend fun cose(
    signer: KeyMaterial,
    protectedKey: CoseHeaderIdentifierFun<KeyMaterial>? = null,
    unprotectedKey: CoseHeaderIdentifierFun<KeyMaterial>? = null,
): CoseSign1<CoseHeaderMdoc, ByteArray> = SignCose<CoseHeaderMdoc, ByteArray>(
    keyMaterial = signer,
    headerFactory = CoseHeaderMdoc,
    protectedHeaderIdentifier = protectedKey,
    unprotectedHeaderIdentifier = unprotectedKey,
).invoke(null, byteArrayOf(1, 2, 3), ByteArraySerializer()).getOrThrow()

private suspend fun KeyMaterial.derChain() = listOf(getCertificate().shouldNotBeNull().asn1.toDer())

/** The items of the `COSE_Sign1` array of this message, each in its CBOR encoding. */
private fun CoseSign1<*, *>.items(): List<ByteArray> =
    CborRaw.deserialize(raw.encodeToByteArray()).items().map { it.encoded }

/** An untagged `COSE_Sign1` assembled by hand from the CBOR encodings of its four [items]. */
private fun coseSign1ByHand(items: List<ByteArray>): ByteArray =
    items.fold(byteArrayOf(0x84.toByte())) { acc, item -> acc + item }

private fun CheckOutcome.failureMessage() = shouldBeInstanceOf<Failed>().throwable.message.shouldNotBeNull()

val SignatureCheckTest by matrixSuite {
    val check = SignatureCheck()

    "JWS" - {
        "x5c only verifies with the leaf, and returns the chain for the trust check" {
            val signer = EphemeralKeyWithSelfSignedCert()
            val verification = check.verify(jws(signer) { it.copy(certificateChain = signer.derChain()) })

            verification.outcome shouldBe Passed
            verification.certificateChain shouldBe signer.chain()
            verification.key shouldBe signer.publicKey
        }

        "x5c that can not be parsed fails, also with a jwk" {
            val signer = EphemeralKeyWithoutCert()
            val jws = jws(signer) {
                it.copy(jsonWebKey = signer.jsonWebKey, certificateChain = listOf(byteArrayOf(0x00)))
            }

            val verification = check.verify(jws)

            verification.outcome.shouldBeInstanceOf<Failed>()
            verification.certificateChain.shouldBeNull()
            verification.key.shouldBeNull()
        }

        "jwk only verifies with it" {
            val signer = EphemeralKeyWithoutCert()
            val verification = check.verify(jws(signer) { it.copy(jsonWebKey = signer.jsonWebKey) })

            verification.outcome shouldBe Passed
            verification.certificateChain.shouldBeNull()
        }

        "jwk with the key of the x5c leaf verifies" {
            val signer = EphemeralKeyWithSelfSignedCert()

            check.verify(jws(signer) { it.copy(jsonWebKey = signer.jsonWebKey, certificateChain = signer.derChain()) })
                .outcome shouldBe Passed
        }

        // The forgery VerifyJwsObject accepts: signed with the attacker's jwk, next to a chain the trust check accepts
        "jwk of another key than the x5c leaf fails, although the signature verifies with the jwk" {
            val trusted = EphemeralKeyWithSelfSignedCert()
            val attacker = EphemeralKeyWithoutCert()
            val verification = check.verify(
                jws(attacker) { it.copy(jsonWebKey = attacker.jsonWebKey, certificateChain = trusted.derChain()) }
            )

            verification.outcome.failureMessage() shouldContain "different keys"
            verification.key.shouldBeNull()
            verification.certificateChain shouldBe trusted.chain()
        }

        "a did:key in kid verifies, but must not differ from the x5c leaf" {
            val signer = EphemeralKeyWithSelfSignedCert()
            val other = EphemeralKeyWithoutCert()

            check.verify(jws(signer) { it.copy(keyId = signer.publicKey.didEncoded) }).outcome shouldBe Passed
            check.verify(
                jws(signer) { it.copy(keyId = other.publicKey.didEncoded, certificateChain = signer.derChain()) }
            ).outcome.failureMessage() shouldContain "different keys"
        }

        "a kid that only names a key is no key" {
            val signer = EphemeralKeyWithSelfSignedCert()

            check.verify(jws(signer) { it.copy(keyId = "key-1", certificateChain = signer.derChain()) })
                .outcome shouldBe Passed
        }

        "a tampered payload fails" {
            val signer = EphemeralKeyWithoutCert()
            val parts = jws(signer) { it.copy(jsonWebKey = signer.jsonWebKey) }.toString().split(".")
            val forgedPayload = JsonObject(mapOf("iss" to JsonPrimitive("https://attacker.example.com"))).toString()
                .encodeToByteArray().encodeToString(Base64UrlStrict)
            val tampered = JwsCompact<JwsHeaderRfc7515, JsonObject>("${parts[0]}.$forgedPayload.${parts[2]}")

            check.verify(tampered).outcome.shouldBeInstanceOf<Failed>()
        }

        "a key given by the caller is the only one used" {
            val holder = EphemeralKeyWithoutCert()
            val other = EphemeralKeyWithoutCert()
            val signed = jwsSignedByHand(holder, holder.header().copy(jsonWebKey = other.jsonWebKey).toJsonObject())

            check.verify(signed, key = holder.publicKey).outcome shouldBe Passed
            check.verify(signed, key = other.publicKey).outcome.shouldBeInstanceOf<Failed>()
        }

        "without any key it fails" {
            check.verify(jws(EphemeralKeyWithoutCert()) { it.copy(jsonWebKey = null, keyId = null) })
                .outcome.failureMessage() shouldContain "No key"
        }

        "a jku is never followed" {
            val signer = EphemeralKeyWithoutCert()
            val signed = jws(signer) {
                it.copy(jsonWebKey = null, keyId = "signer", jsonWebKeySetUrl = "https://issuer.example.com/jwks")
            }

            check.verify(signed).outcome.failureMessage() shouldContain "No key"
            check.verify(signed, key = signer.publicKey).outcome shouldBe Passed
        }

        "a crit header fails, as no extension member is processed" {
            val signer = EphemeralKeyWithSelfSignedCert()
            val header = signer.header()
                .copy(certificateChain = signer.derChain(), crit = listOf("x5t#o")).toJsonObject()
            val signed = jwsSignedByHand(signer, JsonObject(header + ("x5t#o" to JsonPrimitive("value"))))

            val verification = check.verify(signed)

            verification.outcome.failureMessage() shouldContain "Unprocessed critical header"
            verification.key.shouldBeNull()
            verification.certificateChain shouldBe signer.chain()
        }

        "a crit header fails, also with a key given by the caller" {
            val signer = EphemeralKeyWithoutCert()
            val header = signer.header().copy(crit = listOf("urn:example:critical")).toJsonObject()
            val signed = jwsSignedByHand(signer, JsonObject(header + ("urn:example:critical" to JsonPrimitive(1))))

            val verification = check.verify(signed, key = signer.publicKey)

            verification.outcome.failureMessage() shouldContain "Unprocessed critical header"
        }
    }

    "COSE" - {
        "x5chain in the unprotected or the protected header verifies with the leaf" {
            val signer = EphemeralKeyWithSelfSignedCert()

            check.verify(cose(signer, unprotectedKey = { CoseKeyReference(certificateChain = signer.derChain()) }))
                .let {
                    it.outcome shouldBe Passed
                    it.certificateChain shouldBe signer.chain()
                    it.key shouldBe signer.publicKey
                }
            check.verify(cose(signer, protectedKey = { CoseKeyReference(certificateChain = signer.derChain()) }))
                .outcome shouldBe Passed
        }

        // A message can no longer be created this way, so it is assembled from two signed ones; it fails decoding
        "different chains in the protected and unprotected header fail" {
            val signer = EphemeralKeyWithSelfSignedCert()
            val other = EphemeralKeyWithSelfSignedCert()
            val protectedChain = cose(signer, protectedKey = { CoseKeyReference(certificateChain = signer.derChain()) })
            val unprotectedChain =
                cose(signer, unprotectedKey = { CoseKeyReference(certificateChain = other.derChain()) })
            val signed = protectedChain.items().toMutableList()
                .apply { set(1, unprotectedChain.items()[1]) }
                .let { coseSign1ByHand(it) }

            val result = catchingUnwrapped { check.verify(CoseSign1<CoseHeaderMdoc, ByteArray>(signed)) }

            result.isFailure shouldBe true
        }

        "a did:key in kid other than the x5chain leaf fails" {
            val signer = EphemeralKeyWithSelfSignedCert()
            val attacker = EphemeralKeyWithoutCert()
            val signed = cose(
                attacker,
                protectedKey = { CoseKeyReference(keyId = attacker.publicKey.didEncoded.encodeToByteArray()) },
                unprotectedKey = { CoseKeyReference(certificateChain = signer.derChain()) },
            )

            check.verify(signed).outcome.failureMessage() shouldContain "different keys"
        }

        "other external data fails" {
            val signer = EphemeralKeyWithSelfSignedCert()
            val signed = cose(signer, unprotectedKey = { CoseKeyReference(certificateChain = signer.derChain()) })

            check.verify(signed, externalAad = byteArrayOf(9)).outcome.shouldBeInstanceOf<Failed>()
        }

        // A MAC algorithm can no longer be signed, so the protected header is replaced; it fails decoding
        "a MAC algorithm fails" {
            val signer = EphemeralKeyWithSelfSignedCert()
            val valid = cose(signer, unprotectedKey = { CoseKeyReference(certificateChain = signer.derChain()) })
            // bstr(h'A10105'), i.e. the protected header {1: 5}, with 5 being HMAC 256/256
            val macProtectedHeader = byteArrayOf(0x43, 0xA1.toByte(), 0x01, 0x05)
            val signed = valid.items().toMutableList()
                .apply { set(0, macProtectedHeader) }
                .let { coseSign1ByHand(it) }

            val result = catchingUnwrapped { check.verify(CoseSign1<CoseHeaderMdoc, ByteArray>(signed)) }

            result.isFailure shouldBe true
        }
    }
}
