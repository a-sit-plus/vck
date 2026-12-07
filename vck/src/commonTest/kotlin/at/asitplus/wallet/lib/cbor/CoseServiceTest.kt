package at.asitplus.wallet.lib.cbor

import at.asitplus.catchingUnwrapped
import at.asitplus.iso.CoseHeaderMdoc
import at.asitplus.iso.DeviceKeyInfo
import at.asitplus.iso.MobileSecurityObject
import at.asitplus.iso.ValidityInfo
import at.asitplus.iso.ValueDigest
import at.asitplus.iso.ValueDigestList
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseContentType
import at.asitplus.signum.indispensable.cosef.CoseEllipticCurve
import at.asitplus.signum.indispensable.cosef.CoseKey
import at.asitplus.signum.indispensable.cosef.CoseKeyOperation
import at.asitplus.signum.indispensable.cosef.CoseKeyParams
import at.asitplus.signum.indispensable.cosef.CoseKeyType
import at.asitplus.signum.indispensable.cosef.CoseMac0
import at.asitplus.signum.indispensable.cosef.CoseMacCreator
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.CoseSigner
import at.asitplus.signum.indispensable.cosef.coseKey
import at.asitplus.signum.indispensable.cosef.io.Base16Strict
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.mac.HMAC
import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.EphemeralKeyWithSelfSignedCert
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.es256Key
import at.asitplus.wallet.lib.validation.CheckOutcome
import at.asitplus.wallet.lib.validation.SignatureCheck
import io.github.z4kn4fein.semver.Version
import io.kotest.engine.runBlocking
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import io.ktor.util.*
import io.matthewnelson.encoding.base16.Base16
import io.matthewnelson.encoding.core.Decoder.Companion.decodeToByteArray
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.encodeToByteArray
import kotlin.random.Random
import kotlin.time.Clock

@OptIn(ExperimentalSerializationApi::class)
val CoseServiceTest by matrixSuite {

    fixture {
        val key = runBlocking { EphemeralKeyWithoutCert(es256Key) }
        object {
            val signKeyMaterial = key
            val signCose = SignCose<CoseHeaderMdoc, ByteArray>(signKeyMaterial, CoseHeaderMdoc)
            val signCoseMso = SignCose<CoseHeaderMdoc, MobileSecurityObject>(signKeyMaterial, CoseHeaderMdoc)
            val signCoseDetached = SignCoseDetached<CoseHeaderMdoc, ByteArray>(signKeyMaterial, CoseHeaderMdoc)
            val randomPayload = Random.nextBytes(32)
            val signCoseKey = signKeyMaterial.publicKey.coseKey

            val macAlgorithm = HMAC.SHA256
            val rawKey = Random.nextBytes(32)
            val macCoseKey =
                CoseKey.forMacKey(macAlgorithm, rawKey, null, CoseKeyOperation.MAC_CREATE, CoseKeyOperation.MAC_VERIFY)
            val macCose = MacCose<CoseHeaderMdoc, ByteArray>(macCoseKey, CoseHeaderMdoc)
            val macCoseMso = MacCose<CoseHeaderMdoc, MobileSecurityObject>(macCoseKey, CoseHeaderMdoc)
            val macCoseDetached = MacCoseDetached<CoseHeaderMdoc, ByteArray>(macCoseKey, CoseHeaderMdoc)
        }
    } - {

        // "T" translates to 54 hex = "bytes(20)" in CBOR meaning,
        // so we'll test if our implementation really uses the plain bytes,
        // and does not truncate it after reading 20 bytes during deserialization
        test("signed object with pseudo-random bytes can be verified") {
            val parameterSerializer = ByteArraySerializer()
            val payloadToUse = "This is the content: ".encodeToByteArray() + it.randomPayload
            val signed = it.signCose(
                type = null,
                payload = payloadToUse,
                serializer = parameterSerializer
            ).getOrThrow()

            signed.payload shouldBe payloadToUse
            signed.raw.plainPayload shouldBe payloadToUse
            signed.signature.shouldNotBeNull()

            val serialized = signed.encodeToByteArray()

            val parsed = CoseSign1<CoseHeaderMdoc, ByteArray>(serialized)
                .shouldBe(signed)

            VerifyCoseSignatureWithKey<ByteArray>()(parsed, it.signCoseKey, byteArrayOf(), null).isSuccess shouldBe true
        }

        test("signed object without key in header, but with a trusted key, can be verified") {
            val signed = it.signCose(
                type = null,
                payload = it.randomPayload,
                serializer = ByteArraySerializer(),
            ).getOrThrow()

            val trustedKey = it.signCoseKey
            VerifyCoseSignatureTrusted<ByteArray>(trustedKeys = { _ -> setOf(trustedKey) })(
                signed, byteArrayOf(), null
            ).isSuccess shouldBe true
        }

        test("signed object with certificate in header, that key not being trusted, can not be verified") {
            val keyMaterial = EphemeralKeyWithSelfSignedCert()
            val signCose = SignCose<CoseHeaderMdoc, ByteArray>(
                keyMaterial,
                CoseHeaderMdoc,
                unprotectedHeaderIdentifier = CoseHeaderCertificate(),
            )
            val signed = signCose(
                type = null,
                payload = it.randomPayload,
                serializer = ByteArraySerializer(),
            ).getOrThrow()
            val otherKey = EphemeralKeyWithoutCert().publicKey.coseKey

            // the signature itself is fine, but the signer is not on the trust list
            VerifyCoseSignatureWithKey<ByteArray>()(
                signed, keyMaterial.publicKey.coseKey, byteArrayOf(), null
            ).isSuccess shouldBe true
            VerifyCoseSignatureTrusted<ByteArray>(trustedKeys = { setOf(otherKey) })(
                signed, byteArrayOf(), null
            ).isSuccess shouldBe false
        }

        test("mac object with pseudo-random bytes can be verified") {
            val parameterSerializer = ByteArraySerializer()
            val payloadToUse = "This is the content: ".encodeToByteArray() + it.randomPayload
            val maced = it.macCose(
                type = null,
                payload = payloadToUse,
                serializer = parameterSerializer
            ).getOrThrow()

            maced.payload shouldBe payloadToUse
            maced.raw.plainPayload shouldBe payloadToUse
            maced.tag.shouldNotBeNull()

            val serialized = maced.encodeToByteArray()

            val parsed = CoseMac0<CoseHeaderMdoc, ByteArray>(serialized)
                .shouldBe(maced)

            VerifyCoseMacWithKey<ByteArray>()(parsed, it.macCoseKey, byteArrayOf(), null).isSuccess shouldBe true
        }

        test("signed object with random bytes can be verified") {
            val parameterSerializer = ByteArraySerializer()
            val signCose = SignCose<CoseHeaderMdoc, ByteArray>(
                it.signKeyMaterial,
                CoseHeaderMdoc,
                unprotectedHeaderIdentifier = CoseHeaderIdentifierFun {
                    CoseKeyReference(keyId = "key".encodeToByteArray())
                },
            )
            val signed = signCose(
                type = null,
                payload = it.randomPayload,
                serializer = parameterSerializer,
            ).getOrThrow()

            signed.payload shouldBe it.randomPayload
            signed.signature.shouldNotBeNull()

            val serialized = signed.encodeToByteArray()

            val parsed = CoseSign1<CoseHeaderMdoc, ByteArray>(serialized)
                .shouldBe(signed)

            VerifyCoseSignatureWithKey<ByteArray>()(parsed, it.signCoseKey, byteArrayOf(), null).isSuccess shouldBe true
        }

        test("maced object with random bytes can be verified") {
            val parameterSerializer = ByteArraySerializer()
            val macCose = MacCose<CoseHeaderMdoc, ByteArray>(
                it.macCoseKey,
                CoseHeaderMdoc,
                unprotectedHeaderIdentifier = CoseHeaderIdentifierFun {
                    CoseKeyReference(keyId = "key".encodeToByteArray())
                },
            )
            val maced = macCose(
                type = null,
                payload = it.randomPayload,
                serializer = parameterSerializer,
            ).getOrThrow()

            maced.payload shouldBe it.randomPayload
            maced.tag.shouldNotBeNull()

            val serialized = maced.encodeToByteArray()

            val parsed = CoseMac0<CoseHeaderMdoc, ByteArray>(serialized)
                .shouldBe(maced)

            VerifyCoseMacWithKey<ByteArray>()(parsed, it.macCoseKey, byteArrayOf(), null).isSuccess shouldBe true
        }

        test("signed object with MSO payload can be verified") {
            val mso = MobileSecurityObject(
                parsedVersion = Version(1, 0),
                digest = Digest.SHA256,
                valueDigests = mapOf(
                    "foo" to ValueDigestList(listOf(ValueDigest(0U, byteArrayOf())))
                ),
                deviceKeyInfo = DeviceKeyInfo(
                    CoseKey(
                        CoseKeyType.EC2,
                        keyParams = CoseKeyParams.EcYBoolParams(CoseEllipticCurve.P256)
                    )
                ),
                docType = "docType",
                validityInfo = ValidityInfo(Clock.System.now(), Clock.System.now(), Clock.System.now())
            )
            val signed = it.signCoseMso(
                type = null,
                payload = mso,
                serializer = MobileSecurityObject.serializer()
            ).getOrThrow()

            signed.payload shouldBe mso
            signed.signature.shouldNotBeNull()

            val parsed = CoseSign1<CoseHeaderMdoc, MobileSecurityObject>(signed.encodeToByteArray())
                .shouldBe(signed)

            VerifyCoseSignatureWithKey<MobileSecurityObject>()(
                parsed,
                it.signCoseKey,
                byteArrayOf(),
                null
            ).isSuccess shouldBe true
        }

        test("maced object with MSO payload can be verified") {
            val mso = MobileSecurityObject(
                parsedVersion = Version(1, 0),
                digest = Digest.SHA256,
                valueDigests = mapOf(
                    "foo" to ValueDigestList(listOf(ValueDigest(0U, byteArrayOf())))
                ),
                deviceKeyInfo = DeviceKeyInfo(
                    it.macCoseKey
                ),
                docType = "docType",
                validityInfo = ValidityInfo(Clock.System.now(), Clock.System.now(), Clock.System.now())
            )
            val maced = it.macCoseMso(
                type = null,
                payload = mso,
                serializer = MobileSecurityObject.serializer()
            ).getOrThrow()

            maced.payload shouldBe mso
            maced.tag.shouldNotBeNull()

            val parsed = CoseMac0<CoseHeaderMdoc, MobileSecurityObject>(maced.encodeToByteArray())
                .shouldBe(maced)

            VerifyCoseMacWithKey<MobileSecurityObject>()(
                parsed,
                it.macCoseKey,
                byteArrayOf(),
                null
            ).isSuccess shouldBe true
        }

        // A `nil` payload is a detached one now, so the content (empty here) has to be supplied for verification
        test("signed object with null payload can be verified") {
            val signed = it.signCoseDetached(null, byteArrayOf(), ByteArraySerializer()).getOrThrow()

            signed.isDetached shouldBe true
            signed.signature.shouldNotBeNull()
            val serialized = signed.encodeToByteArray().apply {
                // A0 = empty map (unprotected header)
                // F6 = CBOR Null (payload)
                // 58 40 = 64 bytes (signature)
                encodeToString(Base16()) shouldContain "A0F65840"
            }

            val parsed = CoseSign1<CoseHeaderMdoc, ByteArray>(serialized).apply {
                payload.shouldBeNull()
                raw shouldBe signed.raw
            }

            VerifyCoseSignatureWithKey<ByteArray>()(parsed, it.signCoseKey, byteArrayOf(), byteArrayOf())
                .isSuccess shouldBe true
        }

        // A `nil` payload is a detached one now, so the content (empty here) has to be supplied for verification
        test("maced object with null payload can be verified") {
            val maced = it.macCoseDetached(null, byteArrayOf(), ByteArraySerializer()).getOrThrow()

            maced.isDetached shouldBe true
            maced.tag.shouldNotBeNull()
            val serialized = maced.encodeToByteArray().apply {
                // A0 = empty map (unprotected header)
                // F6 = CBOR Null (payload)
                // 58 20 = 32 bytes (hmac256)
                encodeToString(Base16()) shouldContain "A0F65820"
            }

            val parsed = CoseMac0<CoseHeaderMdoc, ByteArray>(serialized).apply {
                payload.shouldBeNull()
                raw shouldBe maced.raw
            }

            VerifyCoseMacWithKey<ByteArray>()(parsed, it.macCoseKey, byteArrayOf(), byteArrayOf())
                .isSuccess shouldBe true
        }

        test("signed object with random bytes, transported detached, can be verified") {
            val parameterSerializer = ByteArraySerializer()
            val signed = it.signCoseDetached(
                type = null,
                payload = it.randomPayload,
                serializer = parameterSerializer
            ).getOrThrow()

            signed.isDetached shouldBe true
            signed.detachedPayload shouldBe it.randomPayload
            signed.signature.shouldNotBeNull()

            val serialized = signed.encodeToByteArray().apply {
                // A0 = empty map (unprotected header)
                // F6 = CBOR Null (payload)
                // 58 40 = 64 bytes (signature)
                encodeToString(Base16()) shouldContain "A0F65840"
            }

            // a created view keeps the detached payload, a received one does not
            val parsed = CoseSign1<CoseHeaderMdoc, ByteArray>(serialized).apply {
                payload.shouldBeNull()
                raw shouldBe signed.raw
            }

            with(VerifyCoseSignatureWithKey<ByteArray>()) {
                invoke(parsed, it.signCoseKey, byteArrayOf(), it.randomPayload).isSuccess shouldBe true
                invoke(parsed, it.signCoseKey, byteArrayOf(), it.randomPayload + byteArrayOf(0)).isSuccess shouldBe false
                invoke(parsed, it.signCoseKey, byteArrayOf(), null).isSuccess shouldBe false
            }
        }

        test("maced object with random bytes, transported detached, can be verified") {
            val parameterSerializer = ByteArraySerializer()
            val maced = it.macCoseDetached(
                type = null,
                payload = it.randomPayload,
                serializer = parameterSerializer
            ).getOrThrow()

            maced.isDetached shouldBe true
            maced.detachedPayload shouldBe it.randomPayload
            maced.tag.shouldNotBeNull()

            val serialized = maced.encodeToByteArray().apply {
                // A0 = empty map (unprotected header)
                // F6 = CBOR Null (payload)
                // 58 20 = 32 bytes (HMAC256)
                encodeToString(Base16()) shouldContain "A0F65820"
            }

            // a created view keeps the detached payload, a received one does not
            val parsed = CoseMac0<CoseHeaderMdoc, ByteArray>(serialized).apply {
                payload.shouldBeNull()
                raw shouldBe maced.raw
            }

            with(VerifyCoseMacWithKey<ByteArray>()) {
                invoke(parsed, it.macCoseKey, byteArrayOf(), it.randomPayload).isSuccess shouldBe true
                invoke(parsed, it.macCoseKey, byteArrayOf(), it.randomPayload + byteArrayOf(0)).isSuccess shouldBe false
                invoke(parsed, it.macCoseKey, byteArrayOf(), null).isSuccess shouldBe false
            }
        }

        test("signed object with the certificate chain in both buckets can not be decoded") {
            val keyMaterial = EphemeralKeyWithSelfSignedCert()
            val signed = SignCose<CoseHeaderMdoc, ByteArray>(
                keyMaterial,
                CoseHeaderMdoc,
                protectedHeaderIdentifier = CoseHeaderCertificate(),
            )(
                type = null,
                payload = it.randomPayload,
                serializer = ByteArraySerializer(),
            ).getOrThrow()
            // VC-K's signer can't put a parameter into both buckets, so add the unprotected one by hand
            val (protectedHeader, _, payload, signature) = CborRaw.deserialize(signed.encodeToByteArray()).items()
            val unprotectedHeader = coseCompliantSerializer.encodeToByteArray(
                CoseHeaderMdoc(certificateChain = signed.header.certificateChain.shouldNotBeNull())
            )
            val inBothBuckets = byteArrayOf(0x84.toByte()) +
                    protectedHeader.encoded + unprotectedHeader + payload.encoded + signature.encoded

            val result = catchingUnwrapped { CoseSign1<CoseHeaderMdoc, ByteArray>(inBothBuckets) }

            result.exceptionOrNull().shouldBeInstanceOf<SerializationException>()
        }

        test("signed status list has its key ID and type protected, its certificate chain unprotected") {
            val keyMaterial = EphemeralKeyWithSelfSignedCert()
            val signCose = SignCose<CoseHeaderStatusList, ByteArray>(
                keyMaterial,
                CoseHeaderStatusList,
                protectedHeaderIdentifier = CoseHeaderKeyIdForKeyMaterial(),
                unprotectedHeaderIdentifier = CoseHeaderCertificate(),
            )

            val signed = signCose(
                type = CoseContentType.MediaType("application/statuslist+cwt"),
                payload = it.randomPayload,
                serializer = ByteArraySerializer(),
            ).getOrThrow()

            signed.apply {
                header.keyId shouldBe keyMaterial.identifier.encodeToByteArray()
                header.type shouldBe CoseContentType.MediaType("application/statuslist+cwt")
                header.certificateChain.shouldNotBeNull().single() shouldBe
                        keyMaterial.getCertificate().shouldNotBeNull().asn1.toDer()
                unprotectedLabels shouldBe setOf(CoseHeaderLabels.CERTIFICATE_CHAIN)
                VerifyCoseSignatureWithKey<ByteArray>()(this, keyMaterial.publicKey.coseKey, byteArrayOf(), null)
                    .isSuccess shouldBe true
            }
        }

        test("signer whose protected and unprotected identifiers both set the key ID fails") {
            val signCose = SignCose<CoseHeaderMdoc, ByteArray>(
                it.signKeyMaterial,
                CoseHeaderMdoc,
                protectedHeaderIdentifier = CoseHeaderKeyIdForKeyMaterial(),
                unprotectedHeaderIdentifier = CoseHeaderKeyIdForKeyMaterial(),
            )

            val result = signCose(type = null, payload = it.randomPayload, serializer = ByteArraySerializer())

            result.exceptionOrNull().shouldBeInstanceOf<IllegalArgumentException>()
        }

        test("signer with the header of ISO/IEC 18013-5 fails for a type") {
            val result = it.signCose(
                type = CoseContentType.MediaType("application/statuslist+cwt"),
                payload = it.randomPayload,
                serializer = ByteArraySerializer(),
            )

            result.exceptionOrNull().shouldBeInstanceOf<IllegalArgumentException>()
        }

        "unprotected algorithm" - {
            // VC-K's signers can't create these, Signum's can

            test("signed object is rejected by VerifyCoseSignatureWithKey") {
                val signed = CoseSigner(it.signKeyMaterial).sign1(
                    header = CoseHeaderMdoc(algorithm = CoseAlgorithm.Signature.ES256),
                    payload = it.randomPayload,
                    payloadSerializer = ByteArraySerializer(),
                    headerSerializer = CoseHeaderMdoc.serializer(),
                    unprotectedLabels = setOf(CoseHeaderLabels.ALGORITHM),
                )

                val result = VerifyCoseSignatureWithKey<ByteArray>()(signed, it.signCoseKey, byteArrayOf(), null)

                result.exceptionOrNull().shouldNotBeNull().message.shouldNotBeNull() shouldContain "not protected"
            }

            test("signed object with a certificate is rejected by VerifyCoseSignature") {
                val keyMaterial = EphemeralKeyWithSelfSignedCert(es256Key)
                val signed = CoseSigner(keyMaterial).sign1(
                    header = CoseHeaderMdoc(
                        algorithm = CoseAlgorithm.Signature.ES256,
                        certificateChain = listOf(keyMaterial.getCertificate().shouldNotBeNull().asn1.toDer()),
                    ),
                    payload = it.randomPayload,
                    payloadSerializer = ByteArraySerializer(),
                    headerSerializer = CoseHeaderMdoc.serializer(),
                    unprotectedLabels = setOf(CoseHeaderLabels.ALGORITHM),
                )

                val result = VerifyCoseSignature<ByteArray>()(signed, byteArrayOf(), null)

                result.exceptionOrNull().shouldNotBeNull().message.shouldNotBeNull() shouldContain "not protected"
            }

            test("signed object with a certificate is rejected by SignatureCheck") {
                val keyMaterial = EphemeralKeyWithSelfSignedCert(es256Key)
                val signed = CoseSigner(keyMaterial).sign1(
                    header = CoseHeaderMdoc(
                        algorithm = CoseAlgorithm.Signature.ES256,
                        certificateChain = listOf(keyMaterial.getCertificate().shouldNotBeNull().asn1.toDer()),
                    ),
                    payload = it.randomPayload,
                    payloadSerializer = ByteArraySerializer(),
                    headerSerializer = CoseHeaderMdoc.serializer(),
                    unprotectedLabels = setOf(CoseHeaderLabels.ALGORITHM),
                )

                val result = SignatureCheck().verify(signed)

                result.outcome.shouldBeInstanceOf<CheckOutcome.Failed>()
                    .throwable.message.shouldNotBeNull() shouldContain "not protected"
            }

            test("maced object is rejected by VerifyCoseMacWithKey") {
                val maced = CoseMacCreator(CoseAlgorithm.MAC.HS256, it.rawKey).mac0(
                    header = CoseHeaderMdoc(algorithm = CoseAlgorithm.MAC.HS256),
                    payload = it.randomPayload,
                    payloadSerializer = ByteArraySerializer(),
                    headerSerializer = CoseHeaderMdoc.serializer(),
                    unprotectedLabels = setOf(CoseHeaderLabels.ALGORITHM),
                )

                val result = VerifyCoseMacWithKey<ByteArray>()(maced, it.macCoseKey, byteArrayOf(), null)

                result.exceptionOrNull().shouldNotBeNull().message.shouldNotBeNull() shouldContain "not protected"
            }
        }

        // https://github.com/cose-wg/Examples/tree/master/sign1-tests
        "sample 01 can be verified" {
            val input = """
            D28441A0A201260442313154546869732069732074686520636F6E74656E742E584087DB0D2E5571843B78AC33ECB2830DF7B6E0A4D5
            B7376DE336B23C591C90C425317E56127FBE04370097CE347087B233BF722B64072BEB4486BDA4031D27244F
        """.trimIndent()

            val signed = CoseSign1<CoseHeaderMdoc, ByteArray>(input.decodeToByteArray(Base16()))

            signed.payload shouldBe "546869732069732074686520636F6E74656E742E".decodeToByteArray(Base16())
            signed.signatureInput()
                .encodeToString(Base16Strict) shouldBe "846A5369676E617475726531404054546869732069732074686520636F6E74656E742E"
        }

        // https://github.com/cose-wg/Examples/tree/master/sign1-tests
        "sample 02 can be verified" {
            val input = """
            D28443A10126A10442313154546869732069732074686520636F6E74656E742E584010729CD711CB3813D8D8E944A8DA7111E7B258C9
            BDCA6135F7AE1ADBEE9509891267837E1E33BD36C150326AE62755C6BD8E540C3E8F92D7D225E8DB72B8820B
        """.trimIndent()

            val signed = CoseSign1<CoseHeaderMdoc, ByteArray>(input.decodeToByteArray(Base16()))

            signed.payload shouldBe "546869732069732074686520636F6E74656E742E".decodeToByteArray(Base16())
            signed.signatureInput(externalAad = "11aa22bb33cc44dd55006699".decodeToByteArray(Base16()))
                .encodeToString(Base16Strict) shouldBe "846A5369676E61747572653143A101264C11AA22BB33CC44DD5500669954546869732069732074686520636F6E74656E742E"
        }

        // https://github.com/cose-wg/Examples/tree/master/sign1-tests
        "sample 03 can be verified" {
            val input = """
            8443A10126A10442313154546869732069732074686520636F6E74656E742E58408EB33E4CA31D1C465AB05AAC34CC6B23D58FEF5C08
            3106C4D25A91AEF0B0117E2AF9A291AA32E14AB834DC56ED2A223444547E01F11D3B0916E5A4C345CACB36
        """.trimIndent()

            val signed = CoseSign1<CoseHeaderMdoc, ByteArray>(input.decodeToByteArray(Base16()))

            signed.payload shouldBe "546869732069732074686520636F6E74656E742E".decodeToByteArray(Base16())
            signed.signatureInput() shouldBe "846A5369676E61747572653143A101264054546869732069732074686520636F6E74656E742E".decodeToByteArray(
                Base16()
            )
        }

        // https://github.com/cose-wg/Examples/tree/master/mac0-tests
        "MAC0 sample 01 can be verified" {
            val input = """
            D18441A0A1010554546869732069732074686520636F6E74656E742E5820176DCE14C1E57430C13658233F41DC89AA4FA0FF9B8783F23B0EF51CA6B026BC
        """.trimIndent()

            val maced = CoseMac0<CoseHeaderMdoc, ByteArray>(input.decodeToByteArray(Base16()))

            maced.payload shouldBe "546869732069732074686520636F6E74656E742E".decodeToByteArray(Base16())
            maced.macInput()
                .encodeToString(Base16Strict) shouldBe "84644D414330404054546869732069732074686520636F6E74656E742E"
        }

        // https://github.com/cose-wg/Examples/tree/master/mac0-tests
        "MAC0 sample 02 can be verified" {
            val input = """
            D18440A1010554546869732069732074686520636F6E74656E742E58200FECAEC59BB46CC8A488AACA4B205E322DD52696B75A45768D3C302DD4BAE2F7
        """.trimIndent()

            val maced = CoseMac0<CoseHeaderMdoc, ByteArray>(input.decodeToByteArray(Base16()))

            maced.payload shouldBe "546869732069732074686520636F6E74656E742E".decodeToByteArray(Base16())
            maced.macInput("ff00ee11dd22cc33bb44aa559966".hexToByteArray())
                .encodeToString(Base16Strict) shouldBe "84644D414330404EFF00EE11DD22CC33BB44AA55996654546869732069732074686520636F6E74656E742E"
        }

        // https://github.com/cose-wg/Examples/tree/master/mac0-tests
        "MAC0 sample 03 can be verified" {
            val input = """
            8440A1010554546869732069732074686520636F6E74656E742E5820176DCE14C1E57430C13658233F41DC89AA4FA0FF9B8783F23B0EF51CA6B026BC
        """.trimIndent()

            val maced = CoseMac0<CoseHeaderMdoc, ByteArray>(input.decodeToByteArray(Base16()))

            maced.payload shouldBe "546869732069732074686520636F6E74656E742E".decodeToByteArray(Base16())
            maced.macInput()
                .encodeToString(Base16Strict) shouldBe "84644D414330404054546869732069732074686520636F6E74656E742E"
        }
    }
}
