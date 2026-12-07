package at.asitplus.wallet.lib.agent.relyingParty

import at.asitplus.dcapi.DCAPIHandover
import at.asitplus.iso.CoseHeaderLegacy
import at.asitplus.iso.DeviceRequest
import at.asitplus.iso.DeviceRequestInfo
import at.asitplus.iso.ReaderAuthentication
import at.asitplus.iso.ReaderAuthenticationAll
import at.asitplus.iso.SessionTranscript
import at.asitplus.iso.UseCase
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.EphemeralKeyWithSelfSignedCert
import at.asitplus.wallet.lib.agent.validation.relyingParty.ReaderAuthenticationVerifier
import at.asitplus.wallet.lib.cbor.CoseHeaderCertificate
import at.asitplus.wallet.lib.cbor.SignCoseDetached
import io.github.z4kn4fein.semver.Version
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldBeSingleton
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray
import net.orandja.obor.codec.Cbor
import net.orandja.obor.data.CborArray
import net.orandja.obor.data.CborMap
import net.orandja.obor.data.CborMapEntry
import net.orandja.obor.data.CborObject

val ReaderAuthenticationVerifierTest by matrixSuite {
    val transcript = SessionTranscript.DcApi(DCAPIHandover(DCAPIHandover.TYPE_DCAPI, ByteArray(32)))
    val changedTranscript = SessionTranscript.DcApi(DCAPIHandover(DCAPIHandover.TYPE_DCAPI, ByteArray(32) { 1 }))

    "detached content retains the original tagged request bytes" {
        val doc = mdocDocRequest()
        val rawItems = byteArrayOf(0xA0.toByte())
        val rawInfo = byteArrayOf(0xA1.toByte(), 0x00, 0x01)
        val original = doc.copy(itemsRequest = ByteStringWrapper(doc.itemsRequest.value, rawItems))
        val request = DeviceRequest(
            parsedVersion = Version(1, 1),
            docRequests = arrayOf(original),
            deviceRequestInfo = ByteStringWrapper(DeviceRequestInfo(), rawInfo),
        )
        val single = ReaderAuthentication.detachedPayload(original, transcript)
        val all = ReaderAuthenticationAll.detachedPayload(request, transcript)
        fun ByteArray.containsBytes(fragment: ByteArray) = asList().windowed(fragment.size).any {
            it == fragment.asList()
        }
        single.containsBytes(byteArrayOf(0xD8.toByte(), 0x18, 0x41, 0xA0.toByte())) shouldBe true
        all.containsBytes(byteArrayOf(0xD8.toByte(), 0x18, 0x41, 0xA0.toByte())) shouldBe true
        all.containsBytes(byteArrayOf(0xD8.toByte(), 0x18, 0x43, 0xA1.toByte(), 0x00, 0x01)) shouldBe true
        // last item request h'a0', then a plain null for the absent DeviceRequestInfoBytes, not #6.24(null)
        ReaderAuthenticationAll.detachedPayload(
            DeviceRequest(parsedVersion = Version(1, 1), docRequests = arrayOf(original)), transcript
        ).takeLast(3) shouldBe listOf(0x41, 0xA0, 0xF6).map { it.toByte() }
    }

    "a request signed over items encoded in another key order verifies after it was encoded again" {
        val signer = EphemeralKeyWithSelfSignedCert()
        val doc = mdocDocRequest()
        // The ItemsRequest as received, in another key order than this library encodes, as CBOR does not mandate one
        val receivedItemsRequest = coseCompliantSerializer.encodeToByteArray(doc.itemsRequest.value)
            .withReversedKeys()
        val receivedDocRequest = doc.copy(
            itemsRequest = ByteStringWrapper(doc.itemsRequest.value, receivedItemsRequest)
        )
        val unsigned = DeviceRequest(parsedVersion = Version(1, 1), docRequests = arrayOf(receivedDocRequest))
        val signed = SignCoseDetached<ByteArray>(signer, unprotectedHeaderModifier = CoseHeaderCertificate())(
            header = null,
            unprotectedLabels = setOf(),
            payload = ReaderAuthenticationAll.detachedPayload(unsigned, transcript),
            serializer = ByteArraySerializer(),
        ).getOrThrow()
        val request = unsigned.copy(readerAuthAll = arrayOf(signed))
        val signedPerDoc = DeviceRequest(
            parsedVersion = Version(1, 1),
            docRequests = arrayOf(
                receivedDocRequest.copy(
                    readerAuth = SignCoseDetached<ByteArray>(
                        signer, unprotectedHeaderModifier = CoseHeaderCertificate()
                    )(
                        header = null,
                        unprotectedLabels = setOf(),
                        payload = ReaderAuthentication.detachedPayload(receivedDocRequest, transcript),
                        serializer = ByteArraySerializer(),
                    ).getOrThrow()
                )
            ),
        )

        for (signedRequest in listOf(request, signedPerDoc)) {
            val encodedAgain = coseCompliantSerializer.decodeFromByteArray<DeviceRequest>(
                coseCompliantSerializer.encodeToByteArray(signedRequest)
            )

            encodedAgain.docRequests.single().itemsRequest.serialized shouldBe receivedItemsRequest
            ReaderAuthenticationVerifier().authenticate(encodedAgain, transcript).getOrThrow()
                .unauthenticatedDocRequests.shouldBeEmpty()
        }
    }

    "readerAuthAll covers every document and binds the transcript" {
        val signer = EphemeralKeyWithSelfSignedCert()
        val requests = arrayOf(mdocDocRequest(), mdocDocRequest(claimNames = listOf("given_name")))
        val unsigned = DeviceRequest(parsedVersion = Version(1, 1), docRequests = requests)
        val signed = SignCoseDetached<ByteArray>(signer, unprotectedHeaderModifier = CoseHeaderCertificate())(
            header = null,
            unprotectedLabels = setOf(),
            payload = ReaderAuthenticationAll.detachedPayload(unsigned, transcript),
            serializer = ByteArraySerializer(),
        ).getOrThrow()
        val request =
            DeviceRequest(parsedVersion = Version(1, 1), docRequests = requests, readerAuthAll = arrayOf(signed))

        ReaderAuthenticationVerifier().authenticate(request, transcript).isSuccess shouldBe true
        ReaderAuthenticationVerifier().authenticate(request, changedTranscript).isFailure shouldBe true
        ReaderAuthenticationVerifier().authenticate(
            DeviceRequest(
                parsedVersion = Version(1, 1),
                docRequests = arrayOf(requests[0], mdocDocRequest())
            ), transcript
        )
            .isFailure shouldBe true
        ReaderAuthenticationVerifier().authenticate(
            DeviceRequest(
                parsedVersion = Version(1, 1),
                docRequests = requests,
                deviceRequestInfo = ByteStringWrapper(DeviceRequestInfo()),
                readerAuthAll = arrayOf(signed),
            ),
            transcript,
        ).isFailure shouldBe true

        val malformedChain = signed.withItems(
            unprotectedHeader = coseCompliantSerializer.encodeToByteArray(
                CoseHeaderLegacy(certificateChain = listOf(byteArrayOf(0x00)))
            ),
        )
        ReaderAuthenticationVerifier().authenticate(
            DeviceRequest(
                parsedVersion = Version(1, 1),
                docRequests = requests,
                readerAuthAll = arrayOf(malformedChain)
            ),
            transcript,
        ).isFailure shouldBe true

        val embeddedPayload = signed.withItems(
            payload = coseCompliantSerializer.encodeToByteArray(ByteArraySerializer(), byteArrayOf(0x00)),
        )
        ReaderAuthenticationVerifier().authenticate(
            DeviceRequest(
                parsedVersion = Version(1, 1),
                docRequests = requests,
                readerAuthAll = arrayOf(embeddedPayload)
            ),
            transcript,
        ).isFailure shouldBe true
    }

    "every readerAuthAll that verifies yields its chain, one that does not is ignored" {
        val signer = EphemeralKeyWithSelfSignedCert()
        val other = EphemeralKeyWithSelfSignedCert()
        val requests = arrayOf(mdocDocRequest())
        val unsigned = DeviceRequest(parsedVersion = Version(1, 1), docRequests = requests)
        suspend fun signWith(key: EphemeralKeyWithSelfSignedCert) = SignCoseDetached<ByteArray>(
            key, unprotectedHeaderModifier = CoseHeaderCertificate()
        )(
            header = null,
            unprotectedLabels = setOf(),
            payload = ReaderAuthenticationAll.detachedPayload(unsigned, transcript),
            serializer = ByteArraySerializer(),
        ).getOrThrow()

        val first = signWith(other)
        val second = signWith(signer)
        val invalidFirst = first.withItems(signature = second.items()[3].encoded)
        val request = DeviceRequest(
            parsedVersion = Version(1, 1),
            docRequests = requests,
            readerAuthAll = arrayOf(invalidFirst, second)
        )

        ReaderAuthenticationVerifier().authenticate(request, transcript).getOrThrow().apply {
            chains.shouldBeSingleton().first().first().asn1.toDer() shouldBe signer.getCertificate()!!.asn1.toDer()
            unauthenticatedDocRequests.shouldBeEmpty()
        }
        // e.g. one for each trust framework the reader takes part in, of which the wallet trusts one
        val leaves = listOf(other, signer).map { it.getCertificate()!!.asn1.toDer().toList() }
        ReaderAuthenticationVerifier().authenticate(request.copy(readerAuthAll = arrayOf(first, second)), transcript)
            .getOrThrow().chains.map { it.first().asn1.toDer().toList() } shouldBe leaves
    }

    "a readerAuthAll that does not verify is reported as such, and readerAuth is not used instead" {
        val signer = EphemeralKeyWithSelfSignedCert()
        val request = mdocDocRequest()
        suspend fun sign(payload: ByteArray) = SignCoseDetached<ByteArray>(
            signer, unprotectedHeaderModifier = CoseHeaderCertificate()
        )(
            header = null,
            unprotectedLabels = setOf(),
            payload = payload,
            serializer = ByteArraySerializer(),
        ).getOrThrow()
        val signedDoc = request.copy(readerAuth = sign(ReaderAuthentication.detachedPayload(request, transcript)))
        val unsigned = DeviceRequest(parsedVersion = Version(1, 1), docRequests = arrayOf(signedDoc))
        val readerAuthAll = sign(ReaderAuthenticationAll.detachedPayload(unsigned, changedTranscript))

        ReaderAuthenticationVerifier().authenticate(unsigned.copy(readerAuthAll = arrayOf(readerAuthAll)), transcript)
            .exceptionOrNull().shouldNotBeNull().message shouldBe "No readerAuthAll signature verifies"
    }

    "individual readerAuth may cover some documents, all with one reader certificate" {
        val signer = EphemeralKeyWithSelfSignedCert()
        val otherSigner = EphemeralKeyWithSelfSignedCert()
        suspend fun signedRequest(index: Int, useOtherSigner: Boolean = false) = mdocDocRequest(
            claimNames = listOf("claim$index")
        ).let { request ->
            val signature = SignCoseDetached<ByteArray>(
                if (useOtherSigner) otherSigner else signer,
                unprotectedHeaderModifier = CoseHeaderCertificate(),
            )(
                header = null,
                unprotectedLabels = setOf(),
                payload = ReaderAuthentication.detachedPayload(request, transcript),
                serializer = ByteArraySerializer(),
            ).getOrThrow()
            request.copy(readerAuth = signature)
        }

        val first = signedRequest(1)
        val second = signedRequest(2)
        ReaderAuthenticationVerifier().authenticate(
            DeviceRequest(
                parsedVersion = Version(1, 1),
                docRequests = arrayOf(first, second)
            ), transcript
        )
            .isSuccess shouldBe true
        ReaderAuthenticationVerifier().authenticate(
            DeviceRequest(parsedVersion = Version(1, 1), docRequests = arrayOf(mdocDocRequest(), first)),
            transcript
        ).getOrThrow().apply {
            chains.shouldBeSingleton().first().first().asn1.toDer() shouldBe signer.getCertificate()!!.asn1.toDer()
            unauthenticatedDocRequests shouldBe listOf(0)
        }
        ReaderAuthenticationVerifier().authenticate(
            DeviceRequest(
                parsedVersion = Version(1, 1),
                docRequests = arrayOf(first, signedRequest(2, true))
            ), transcript
        )
            .isFailure shouldBe true
    }

    "readerAuthAll authenticates the deviceRequestInfo" {
        val signer = EphemeralKeyWithSelfSignedCert()
        val unsigned = DeviceRequest(
            parsedVersion = Version(1, 1),
            docRequests = arrayOf(mdocDocRequest()),
            deviceRequestInfo = singleUseCaseInfo(),
        )
        val request = unsigned.copy(
            readerAuthAll = arrayOf(signDetached(signer, ReaderAuthenticationAll.detachedPayload(unsigned, transcript)))
        )

        val reader = ReaderAuthenticationVerifier().authenticate(request, transcript).getOrThrow()

        reader.deviceRequestInfoAuthenticated shouldBe true
    }

    "the readerAuth of document requests does not authenticate the deviceRequestInfo" {
        val signer = EphemeralKeyWithSelfSignedCert()
        val docRequest = mdocDocRequest().let {
            it.copy(readerAuth = signDetached(signer, ReaderAuthentication.detachedPayload(it, transcript)))
        }
        val request = DeviceRequest(
            parsedVersion = Version(1, 1),
            docRequests = arrayOf(docRequest),
            deviceRequestInfo = singleUseCaseInfo(),
        )

        val reader = ReaderAuthenticationVerifier().authenticate(request, transcript).getOrThrow()

        reader.apply {
            unauthenticatedDocRequests.shouldBeEmpty()
            deviceRequestInfoAuthenticated shouldBe false
        }
    }
}

/** A `deviceRequestInfo` with one mandatory use case of the first document request. */
private fun singleUseCaseInfo() = ByteStringWrapper(
    DeviceRequestInfo(useCases = listOf(UseCase(mandatory = true, documentSets = listOf(listOf(0U)))))
)

/** A detached signature of [key] over [payload], with the certificate of [key] in its `x5chain`. */
private suspend fun signDetached(key: EphemeralKeyWithSelfSignedCert, payload: ByteArray) =
    SignCoseDetached<ByteArray>(key, unprotectedHeaderModifier = CoseHeaderCertificate())(
        header = null,
        unprotectedLabels = setOf(),
        payload = payload,
        serializer = ByteArraySerializer(),
    ).getOrThrow()

/** The items protected header, unprotected header, payload and signature of this message, as encoded. */
private fun CoseSign1<CoseHeaderLegacy, ByteArray>.items() = CborRaw.deserialize(encodeToByteArray()).untagged.items()

/**
 * This message as received with the encoded items replaced, which is how a reader may send a message
 * that no signer creates: a malformed one or one with a signature that does not verify.
 */
private fun CoseSign1<CoseHeaderLegacy, ByteArray>.withItems(
    unprotectedHeader: ByteArray = items()[1].encoded,
    payload: ByteArray = items()[2].encoded,
    signature: ByteArray = items()[3].encoded,
) = CoseSign1<CoseHeaderLegacy, ByteArray>(
    byteArrayOf(0x84.toByte()) + items()[0].encoded + unprotectedHeader + payload + signature
)

/** This encoded CBOR with the keys of all its maps reversed, which encodes the same value differently. */
private fun ByteArray.withReversedKeys(): ByteArray =
    Cbor.encodeToByteArray<CborObject>(Cbor.decodeFromByteArray<CborObject>(this).withReversedKeys())
        .also { it.contentEquals(this) shouldBe false }

private fun CborObject.withReversedKeys(): CborObject = when (this) {
    is CborMap -> CborObject.orderedMap(elements.asReversed().map { CborMapEntry(it.key, it.value.withReversedKeys()) })
    is CborArray -> CborArray(elements.map { it.withReversedKeys() }.toMutableList(), indefinite)
    else -> this
}
