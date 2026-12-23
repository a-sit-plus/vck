package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.CoseEllipticCurve
import at.asitplus.signum.indispensable.cosef.CoseKeyParams
import at.asitplus.signum.indispensable.cosef.io.Base16Strict
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import com.goncalossilva.resources.Resource
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.matthewnelson.encoding.core.Decoder.Companion.decodeToByteArray
import kotlinx.serialization.decodeFromByteArray

/** The encoded structure [name] of ISO/IEC FDIS 18013-5:2026, Annex D, as given there. */
private fun example(name: String): ByteArray =
    Resource("iso-18013-5-fdis/$name.hex").readText().filterNot { it.isWhitespace() }.decodeToByteArray(Base16Strict)

/** The hash of `#6.24(bstr .cbor …)`, with the structure given encoded, as the handovers contain it. */
private suspend fun encodedDataHash(encoded: ByteArray): ByteArray =
    CborRaw.deserialize(encoded).embedded().encoded.sha256()

/** Encoding [value] and decoding it again does not lose or change anything. */
private inline fun <reified T> shouldRoundTrip(value: T) {
    coseCompliantSerializer.decodeFromByteArray<T>(cbor(value)) shouldBe value
}

val IsoFdisExamplesTest by matrixSuite {

    "D.5.2 session transcript after Reader QR engagement" {
        val encoded = example("D.5.2-SessionTranscript")

        val decoded = coseCompliantSerializer.decodeFromByteArray<SessionTranscript>(encoded)

        decoded.shouldBeInstanceOf<SessionTranscript.ReaderQr>().apply {
            deviceEngagementBytes shouldBe example("D.5.2-DeviceEngagement")
            readerEngagementBytesHash shouldBe encodedDataHash(example("D.5.2-ReaderEngagement"))
        }
        cbor(decoded) shouldBe encoded
    }

    "D.6.5 session transcript for encrypted documents" {
        val encoded = example("D.6.5-SessionTranscript")
        val request = coseCompliantSerializer.decodeFromByteArray<DeviceRequest>(example("D.6.5-DeviceRequest"))

        val decoded = coseCompliantSerializer.decodeFromByteArray<SessionTranscript>(encoded)

        decoded shouldBe SessionTranscript.EncryptedDocuments(
            EncryptedDocumentsHandover(
                originalSessionTranscriptHash = encodedDataHash(example("D.4-SessionTranscript")),
                encryptionParameters = request.docRequests[1].itemsRequest.value.requestInfo.shouldNotBeNull()
                    .docResponseEncryption.shouldNotBeNull(),
            )
        )
        cbor(decoded) shouldBe encoded
    }

    "D.6.5 requests document response encryption for a third party" {
        val encoded = example("D.6.5-DeviceRequest")

        val decoded = coseCompliantSerializer.decodeFromByteArray<DeviceRequest>(encoded)

        decoded.docRequests shouldHaveSize 2
        decoded.docRequests[1].itemsRequest.value.requestInfo.shouldNotBeNull()
            .docResponseEncryption.shouldNotBeNull().value.apply {
                nonce shouldBe "92ad21dd9248443afbcc9adb81d50535".decodeToByteArray(Base16Strict)
                matchSameDocuments shouldBe 0u
                recipientCertificates shouldBe null
                recipientPublicKey.keyParams.shouldBeInstanceOf<CoseKeyParams.EcYByteArrayParams>()
                    .curve shouldBe CoseEllipticCurve.P256
            }
        shouldRoundTrip(decoded)
    }

    "D.6.5 returns encrypted documents for a third party" {
        val encoded = example("D.6.5-DeviceResponse")

        val decoded = coseCompliantSerializer.decodeFromByteArray<DeviceResponse>(encoded)

        decoded.encryptedDocuments.shouldNotBeNull().single().apply {
            enc.size shouldBe 65
            cipherText.size shouldBe 2583
            docRequestIds shouldBe listOf(1u)
        }
        decoded.documents.shouldNotBeNull().single().docRequestIds shouldBe listOf(0u)
        shouldRoundTrip(decoded)
    }

    "D.6.6 requests a signature over transaction data" {
        val encoded = example("D.6.6-DeviceRequest")

        val decoded = coseCompliantSerializer.decodeFromByteArray<DeviceRequest>(encoded)

        decoded.docRequests.single().itemsRequest.value.apply {
            namespaces.keys shouldBe setOf("com.example.payment", DocRequestInfo.TRANSACTION_DATA_NAMESPACE)
            requestInfo.shouldNotBeNull().transactionData.shouldNotBeNull().apply {
                keys shouldBe setOf("com.example.payment")
                getValue("com.example.payment").mapValues { it.value.text() } shouldBe
                        mapOf("amount" to "20.20", "currency" to "EUR", "merchant" to "Example Merchant")
            }
        }
        shouldRoundTrip(decoded)
    }

    "D.6.7 returns a zero-knowledge proof" {
        val encoded = example("D.6.7-DeviceResponse")

        val decoded = coseCompliantSerializer.decodeFromByteArray<DeviceResponse>(encoded)

        decoded.zkDocuments.shouldNotBeNull().single().apply {
            zkDocumentDataBytes.value.zkSystemId shouldBe "zk1"
            proof.size shouldBe 64
            docRequestIds shouldBe listOf(0u)
        }
        shouldRoundTrip(decoded)
    }

    "D.6.8 requests an SD-JWT VC" {
        val encoded = example("D.6.8-DeviceRequest")

        val decoded = coseCompliantSerializer.decodeFromByteArray<DeviceRequest>(encoded)

        decoded.docRequests shouldHaveSize 2
        decoded.docRequests[0].itemsRequest.value.requestInfo shouldBe null
        decoded.docRequests[1].itemsRequest.value.apply {
            docType shouldBe "urn:example:utopia:photoid:1"
            namespaces.keys shouldBe setOf(DocRequestInfo.MAPPED_NAMESPACE)
            requestInfo shouldBe DocRequestInfo(
                docFormat = DocRequestInfo.DOC_FORMAT_SD_JWT,
                dataElementIdentifierMapping = mapOf(
                    "given_name" to listOf(DataElementPathComponent.Text("given_name")),
                    "age_over_18" to listOf(
                        DataElementPathComponent.Text("age_equal_or_over"),
                        DataElementPathComponent.Text("18"),
                    ),
                    "family_name" to listOf(DataElementPathComponent.Text("family_name")),
                ),
            )
        }
        shouldRoundTrip(decoded)
    }

    "D.6.8 returns an SD-JWT VC" {
        val encoded = example("D.6.8-DeviceResponse")

        val decoded = coseCompliantSerializer.decodeFromByteArray<DeviceResponse>(encoded)

        decoded.documents shouldBe null
        decoded.otherDocuments.shouldNotBeNull().single().apply {
            docFormat shouldBe DocRequestInfo.DOC_FORMAT_SD_JWT
            data.size shouldBe 1646
            docRequestIds shouldBe listOf(1u)
        }
        shouldRoundTrip(decoded)
    }
}
