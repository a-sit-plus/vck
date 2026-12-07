package at.asitplus.wallet.lib.jws

import at.asitplus.catching
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.io.Base64UrlStrict
import at.asitplus.signum.indispensable.josef.JsonWebKeySet
import at.asitplus.signum.indispensable.josef.JweAlgorithm
import at.asitplus.signum.indispensable.josef.JweEncrypted
import at.asitplus.signum.indispensable.josef.JweEncryption
import at.asitplus.signum.indispensable.josef.JweHeader
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.JwsHeader
import at.asitplus.signum.indispensable.josef.JwsRaw
import at.asitplus.signum.indispensable.josef.JwsSigner
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.josef.joseBytes
import at.asitplus.signum.indispensable.josef.toJwsAlgorithm
import at.asitplus.signum.indispensable.josef.typed
import at.asitplus.signum.indispensable.pki.leaf
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.EphemeralKeyWithSelfSignedCert
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.KeyMaterial
import com.benasher44.uuid.uuid4
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.engine.runBlocking
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.matthewnelson.encoding.base64.Base64
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import kotlin.random.Random

val JwsServiceTest by matrixSuite {


    fixture {
        val fixtureKeyId = Random.nextBytes(16).encodeToString(Base64())
        val fixtureKeyMaterial = runBlocking { EphemeralKeyWithoutCert(customKeyId = fixtureKeyId) }
        object {
            val keyId = fixtureKeyId
            val keyMaterial = fixtureKeyMaterial
            val signJwt = SignJwt<ByteArray>(keyMaterial, JwsHeaderCertOrJwk())
            val verifierJwsService = VerifyJwsObject()
            val randomPayload = uuid4().toString()

        }
    } - {
        test("signed object with bytes can be verified") {
            val payload = it.randomPayload.encodeToByteArray()
            val signed = it.signJwt(JwsContentTypeConstants.JWT, payload, ByteArraySerializer()).getOrThrow()
            it.verifierJwsService(signed).getOrThrow()
        }

        test("Object can be reconstructed") {
            val payload = it.randomPayload.encodeToByteArray()
            val signed =
                it.signJwt(JwsContentTypeConstants.JWT, payload, ByteArraySerializer()).getOrThrow().toString()

            val parsed = JwsCompact<JwsHeaderLegacy, ByteArray>(signed)
            parsed.toString() shouldBe signed
            parsed.payload shouldBe payload
            it.verifierJwsService(parsed).getOrThrow()
        }

        test("signed object can be verified") {
            val payload = it.randomPayload.encodeToByteArray()
            val signed = it.signJwt(JwsContentTypeConstants.JWT, payload, ByteArraySerializer()).getOrThrow()
            it.verifierJwsService(signed).getOrThrow()
        }

        test("signed object with jsonWebKey can be verified") {
            val signer = SignJwt<String>(it.keyMaterial, JwsHeaderJwk())
            val signed = signer(null, it.randomPayload, String.serializer()).getOrThrow()
            it.verifierJwsService(signed).getOrThrow()
        }

        test("signed object with kid from jku can be verified") {
            val jku = "https://example.com/" + Random.nextBytes(16).encodeToString(Base64UrlStrict)
            val signer = SignJwt<String>(it.keyMaterial, JwsHeaderJwksUrl(jku))
            val signed = signer(null, it.randomPayload, String.serializer()).getOrThrow()
            val validKey = it.keyMaterial.jsonWebKey
            val jwkSetRetriever = JwkSetRetrieverFunction { JsonWebKeySet(keys = listOf(validKey)) }
            VerifyJwsObject(jwkSetRetriever = jwkSetRetriever)(signed).getOrThrow()
        }

        test("signed object with kid from jku, returning invalid key, can not be verified") {
            val jku = "https://example.com/" + Random.nextBytes(16).encodeToString(Base64UrlStrict)
            val signer = SignJwt<String>(it.keyMaterial, JwsHeaderJwksUrl(jku))
            val signed = signer(null, it.randomPayload, String.serializer()).getOrThrow()
            val invalidKey = EphemeralKeyWithoutCert().jsonWebKey
            val jwkSetRetriever = JwkSetRetrieverFunction { JsonWebKeySet(keys = listOf(invalidKey)) }
            shouldThrowAny { VerifyJwsObject(jwkSetRetriever = jwkSetRetriever)(signed).getOrThrow() }
        }

        test("signed object without public key in header can not be verified") {
            val signer = SignJwt<String>(it.keyMaterial, JwsHeaderNone())
            val signed = signer(null, it.randomPayload, String.serializer()).getOrThrow()

            shouldThrowAny { VerifyJwsObject()(signed).getOrThrow() }
        }

        test("signed object without public key in header, but with a trusted key can be verified") {
            val signer = SignJwt<String>(it.keyMaterial, JwsHeaderNone())
            val signed = signer(null, it.randomPayload, String.serializer()).getOrThrow()

            val trustedKeys = PublicJsonWebKeyLookup { _ -> setOf(it.keyMaterial.jsonWebKey) }
            VerifyJwsObjectTrusted(trustedKeys = trustedKeys)(signed).getOrThrow()
        }

        test("signed object with jsonWebKey in header, that key being trusted, can be verified") {
            val signer = SignJwt<String>(it.keyMaterial, JwsHeaderJwk())
            val signed = signer(null, it.randomPayload, String.serializer()).getOrThrow()

            val trustedKeys = PublicJsonWebKeyLookup { _ -> setOf(it.keyMaterial.jsonWebKey) }
            VerifyJwsObjectTrusted(trustedKeys = trustedKeys)(signed).getOrThrow()
        }

        test("signed object with jsonWebKey in header, that key not being trusted, can not be verified") {
            val signer = SignJwt<String>(it.keyMaterial, JwsHeaderJwk())
            val signed = signer(null, it.randomPayload, String.serializer()).getOrThrow()

            val trustedKeys = PublicJsonWebKeyLookup { _ -> setOf(EphemeralKeyWithoutCert().jsonWebKey) }
            shouldThrowAny { VerifyJwsObjectTrusted(trustedKeys = trustedKeys)(signed).getOrThrow() }
        }

        test("signed object can not be verified against an empty trust list") {
            val signer = SignJwt<String>(it.keyMaterial, JwsHeaderJwk())
            val signed = signer(null, it.randomPayload, String.serializer()).getOrThrow()

            val trustedKeys = PublicJsonWebKeyLookup { _ -> null }
            shouldThrowAny { VerifyJwsObjectTrusted(trustedKeys = trustedKeys)(signed).getOrThrow() }
        }

        test("signed object with an unprocessed critical header can not be verified with its key") {
            val signed = it.keyMaterial.signedWithCriticalMember(it.randomPayload)

            val result = VerifyJwsSignature()(signed, it.keyMaterial.publicKey)

            result.exceptionOrNull().shouldNotBeNull().message.shouldNotBeNull() shouldContain
                    "Unprocessed critical header"
        }

        test("signed object with an unprocessed critical header can not be verified with the key in its header") {
            val signed = it.keyMaterial.signedWithCriticalMember(it.randomPayload)

            val result = VerifyJwsObject()(signed)

            result.isFailure shouldBe true
        }

        test("signed object with a critical header the verifier processes can be verified") {
            val signed = it.keyMaterial.signedWithCriticalMember(it.randomPayload)

            val result = VerifyJwsSignature(processedCriticalHeaders = setOf(CRITICAL_MEMBER))(
                signed,
                it.keyMaterial.publicKey,
            )

            result.isSuccess shouldBe true
        }

        // Signum rejects an empty crit when decoding already, so such a JWS never reaches a verifier
        test("signed object with an empty critical header is rejected") {
            val header = JsonObject(
                it.keyMaterial.legacyHeader().toJsonObject() + (JwsHeaderLegacy.SerialNames.CRITICAL to JsonArray(listOf()))
            )
            val signed = jwsCompactSignedByHand(header, jsonPayload(it.randomPayload), it.keyMaterial).toString()

            val result = catchingUnwrapped {
                VerifyJwsObject()(JwsCompact<JwsHeaderLegacy, String>(signed)).getOrThrow()
            }

            result.exceptionOrNull().shouldNotBeNull().message.shouldNotBeNull() shouldContain "crit"
        }

        test("encrypted object can be decrypted") {
            val encrypter = EncryptJwe()
            val decrypterKey = EphemeralKeyWithoutCert()
            val decrypter = DecryptJwe(decrypterKey)

            val encrypted = encrypter(
                JweHeader(
                    algorithm = JweAlgorithm.ECDH_ES,
                    encryption = JweEncryption.A256GCM,
                    type = "anything",
                ),
                it.randomPayload,
                decrypterKey.jsonWebKey,
            ).getOrThrow().serialize().shouldNotBeNull()

            val parsed = JweEncrypted.deserialize(encrypted)

            decrypter(parsed).getOrThrow()
                .shouldNotBeNull()
                .payload shouldBe it.randomPayload
        }

        val dummyVerifier = VerifyJwsObjectFun { catching { SignatureVerifier.Success } }
        val jadesVerifier = VerifyJwsObjectJades(verifyJwsObject = dummyVerifier)

        test("JAdES verification passes with valid x5t#o parameter (SHA-384)") {
            val keyWithCert = EphemeralKeyWithSelfSignedCert()
            val signed = SignJwt<ByteArray>(keyWithCert, JwsHeaderCertOrJwk())(
                JwsContentTypeConstants.JWT,
                it.randomPayload.encodeToByteArray(),
                ByteArraySerializer()
            ).getOrThrow()

            val validB64Url = Digest.SHA384
                .digest(signed.header.certificateChain!!.leaf.asn1.toDer())
                .encodeToString(Base64UrlStrict)

            val patchedJws = signed.raw.patchHeader {
                put("x5t#o", buildJsonObject {
                    put("digAlg", "S384")
                    put("digVal", validB64Url)
                })
            }.typed<JwsHeaderLegacy, ByteArray>()

            jadesVerifier(patchedJws).isSuccess shouldBe true
        }

        test("JAdES verification fails if x5t#o is present but x5c chain is missing") {
            val signed = it.signJwt(JwsContentTypeConstants.JWT, it.randomPayload.encodeToByteArray(), ByteArraySerializer()).getOrThrow()

            val patchedJws = signed.raw.patchHeader {
                put("x5t#o", buildJsonObject {
                    put("digAlg", "S384")
                    put("digVal", "dummyValue")
                })
            }.typed<JwsHeaderLegacy, ByteArray>()

            shouldThrowAny { jadesVerifier(patchedJws).getOrThrow() }
        }

        test("JAdES verification fails if forbidden sha-256 algorithm is specified") {
            val keyWithCert = EphemeralKeyWithSelfSignedCert()
            val signed = SignJwt<ByteArray>(keyWithCert, JwsHeaderCertOrJwk())(
                JwsContentTypeConstants.JWT,
                it.randomPayload.encodeToByteArray(),
                ByteArraySerializer()
            ).getOrThrow()

            val patchedJws = signed.raw.patchHeader {
                put("x5t#o", buildJsonObject {
                    put("digAlg", "S256")
                    put("digVal", "dummyValue")
                })
            }.typed<JwsHeaderLegacy, ByteArray>()

            shouldThrowAny { jadesVerifier(patchedJws).getOrThrow() }
        }

        test("JAdES verification fails if certificate thumbprint does not match digVal") {
            val keyWithCert = EphemeralKeyWithSelfSignedCert()
            val signed = SignJwt<ByteArray>(keyWithCert, JwsHeaderCertOrJwk())(
                JwsContentTypeConstants.JWT,
                it.randomPayload.encodeToByteArray(),
                ByteArraySerializer()
            ).getOrThrow()

            val patchedJws = signed.raw.patchHeader {
                put("x5t#o", buildJsonObject {
                    put("digAlg", "S384")
                    put("digVal", "invalidMismatchedThumbprint")
                })
            }.typed<JwsHeaderLegacy, ByteArray>()

            shouldThrowAny { jadesVerifier(patchedJws).getOrThrow() }
        }

        test("JAdES verification skips validation and succeeds if x5t#o parameter is absent") {
            val signed = it.signJwt(JwsContentTypeConstants.JWT, it.randomPayload.encodeToByteArray(), ByteArraySerializer()).getOrThrow()

            jadesVerifier(signed).isSuccess shouldBe true
        }

        test("JAdES verification with x5t#o marked critical passes with the default verifier") {
            val signed = EphemeralKeyWithSelfSignedCert().signedJadesWithCriticalX5tO(it.randomPayload)

            val result = VerifyJwsObjectJades()(signed)

            result.isSuccess shouldBe true
        }

        test("JAdES signature with x5t#o marked critical can not be verified without processing x5t#o") {
            val keyWithCert = EphemeralKeyWithSelfSignedCert()
            val signed = keyWithCert.signedJadesWithCriticalX5tO(it.randomPayload)

            val result = VerifyJwsSignature()(signed, keyWithCert.publicKey)

            result.exceptionOrNull().shouldNotBeNull().message.shouldNotBeNull() shouldContain
                    "Unprocessed critical header"
        }
    }
}

/** A header member VC-K does not process, used to mark it critical in [signedWithCriticalMember]. */
private const val CRITICAL_MEMBER = "urn:example:critical"

private fun KeyMaterial.legacyHeader() = JwsHeaderLegacy(
    algorithm = signatureAlgorithm.toJwsAlgorithm(),
    jsonWebKey = jsonWebKey,
)

/** The payload as [SignJwt] serializes a [String]. */
private fun jsonPayload(payload: String) =
    joseCompliantSerializer.encodeToString(String.serializer(), payload).encodeToByteArray()

/** Signed by hand, as [JwsSigner] refuses to sign a `crit` it does not process. */
private suspend fun KeyMaterial.signedWithCriticalMember(payload: String): JwsCompact<JwsHeaderLegacy, String> {
    val header = legacyHeader().copy(crit = listOf(CRITICAL_MEMBER)).toJsonObject()
    return jwsCompactSignedByHand(
        header = JsonObject(header + (CRITICAL_MEMBER to JsonPrimitive("value"))),
        payload = jsonPayload(payload),
        signer = this,
    ).typed<JwsHeaderLegacy, String>()
}

/**
 * A JAdES baseline B signature with `x5t#o` (ETSI TS 119 182-1, 5.2.2.2) marked critical, signed by hand, as
 * [JwsSigner] refuses to sign a `crit` it does not process.
 */
private suspend fun KeyMaterial.signedJadesWithCriticalX5tO(payload: String): JwsCompact<JwsHeaderLegacy, String> {
    val certificate = getCertificate().shouldNotBeNull()
    val header = JwsHeaderLegacy(
        algorithm = signatureAlgorithm.toJwsAlgorithm(),
        certificateChain = listOf(certificate),
        crit = listOf("x5t#o"),
    ).toJsonObject()
    val x5tO = buildJsonObject {
        put("digAlg", "S512")
        put("digVal", Digest.SHA512.digest(certificate.asn1.toDer()).encodeToString(Base64UrlStrict))
    }
    return jwsCompactSignedByHand(
        header = JsonObject(header + ("x5t#o" to x5tO)),
        payload = jsonPayload(payload),
        signer = this,
    ).typed<JwsHeaderLegacy, String>()
}

/** The JSON object of this header, e.g. to add members it does not model for [jwsCompactSignedByHand]. */
fun JwsHeaderLegacy.toJsonObject(): JsonObject =
    joseCompliantSerializer.encodeToJsonElement(JwsHeaderLegacy.serializer(), this).jsonObject

/**
 * Assembles a compact JWS by hand from the protected [header], the [payload] and the [signature] bytes, as they are,
 * e.g. to copy a signature onto another header. [JwsSigner] creates only consistent JWS.
 */
fun jwsCompactByHand(header: JsonObject, payload: ByteArray, signature: ByteArray): JwsCompact.Raw =
    JwsCompact.Raw(
        listOf(
            joseCompliantSerializer.encodeToString(JsonObject.serializer(), header).encodeToByteArray(),
            payload,
            signature,
        ).joinToString(".") { it.encodeToString(Base64UrlStrict) }
    )

/**
 * Signs a compact JWS by hand with [signer], for a protected [header] that [JwsSigner] refuses to sign, e.g. one with
 * a `jwk` of another key than the one of [signer], or with a `crit` naming a member it does not process.
 */
suspend fun jwsCompactSignedByHand(header: JsonObject, payload: ByteArray, signer: Signer): JwsCompact.Raw {
    val headerBytes = joseCompliantSerializer.encodeToString(JsonObject.serializer(), header).encodeToByteArray()
    val signature = signer.sign(JwsRaw.getSignatureInput(headerBytes, payload)).signature
    return jwsCompactByHand(header, payload, signature.joseBytes)
}

/**
 * Mutates a serialized JWS by injecting custom parameters directly into the unverified JSON header block.
 * NOTE: This deliberately invalidates the cryptographic signature. Use for testing only.
 */
fun JwsCompact.Raw.patchHeader(patcher: JsonObjectBuilder.() -> Unit): JwsCompact.Raw {
    val rawHeaderJson = joseCompliantSerializer.decodeFromString<JsonObject>(plainProtectedHeader.decodeToString())

    val updatedHeaderJson = buildJsonObject {
        rawHeaderJson.forEach { (key, value) -> put(key, value) }
        patcher()
    }

    return jwsCompactByHand(updatedHeaderJson, plainPayload, plainSignature)
}

/**
 * Identify [KeyMaterial] with it's [KeyMaterial.identifier] set in [JwsHeader.keyId],
 * and URL set in[JwsHeader.jsonWebKeySetUrl].
 */
class JwsHeaderJwksUrl(val jsonWebKeySetUrl: String) : JwsHeaderIdentifierFun {
    override suspend operator fun invoke(
        it: JwsHeaderLegacy,
        keyMaterial: KeyMaterial,
    ) = it.copy(keyId = keyMaterial.identifier, jsonWebKeySetUrl = jsonWebKeySetUrl)
}
