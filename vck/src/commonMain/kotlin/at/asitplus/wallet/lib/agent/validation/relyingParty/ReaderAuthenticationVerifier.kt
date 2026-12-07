package at.asitplus.wallet.lib.agent.validation.relyingParty

import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.iso.CoseHeaderLegacy
import at.asitplus.iso.DeviceRequest
import at.asitplus.iso.ReaderAuthentication
import at.asitplus.iso.ReaderAuthenticationAll
import at.asitplus.iso.SessionTranscript
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.coseKey
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.wallet.lib.cbor.VerifyCoseSignatureWithKey
import at.asitplus.wallet.lib.cbor.VerifyCoseSignatureWithKeyFun

/** Authenticates an mdoc request with the reader certificates of its signatures. Chain trust is checked separately. */
class ReaderAuthenticationVerifier(
    private val verifySignature: VerifyCoseSignatureWithKeyFun<ByteArray> = VerifyCoseSignatureWithKey(),
) {

    /**
     * Authenticates the mdoc [request] over [transcript] (ISO/IEC DIS 18013-5:2026, 12.5.4),
     * which "can be used for each element individually or all at the same time":
     *  - with `readerAuthAll`, which covers every document request and the `deviceRequestInfo`, every signature that
     *    verifies yields a chain, e.g. one per trust framework of the reader, and the `readerAuth` of document
     *    requests is ignored; if none verifies, the request is not authenticated;
     *  - otherwise, every `readerAuth` of a document request has to verify, all with one reader certificate, and
     *    document requests without one are [AuthenticatedReader.unauthenticatedDocRequests]; a `deviceRequestInfo`
     *    is not authenticated then, as only `ReaderAuthenticationAll` contains it, see
     *    [AuthenticatedReader.deviceRequestInfoAuthenticated].
     *
     * Fails for a request without any reader authentication.
     */
    suspend fun authenticate(
        request: DeviceRequest,
        transcript: SessionTranscript,
    ): KmmResult<AuthenticatedReader> = catching {
        require(request.docRequests.isNotEmpty()) { "DeviceRequest contains no document requests" }

        val readerAuthAll = request.readerAuthAll.orEmpty()
        if (readerAuthAll.isNotEmpty()) {
            val payload = ReaderAuthenticationAll.detachedPayload(request, transcript)
            val results = readerAuthAll.map { verify(it, payload) }
            val chains = results.mapNotNull { it.getOrNull() }
            if (chains.isEmpty()) {
                throw IllegalArgumentException("No readerAuthAll signature verifies", results.last().exceptionOrNull())
            }
            return@catching AuthenticatedReader(
                chains = chains,
                unauthenticatedDocRequests = emptyList(),
                deviceRequestInfoAuthenticated = true,
            )
        }

        val chains = request.docRequests.mapNotNull { docRequest ->
            docRequest.readerAuth?.let {
                verify(it, ReaderAuthentication.detachedPayload(docRequest, transcript)).getOrThrow()
            }
        }
        require(chains.isNotEmpty()) { "The request has no reader authentication" }
        val first = chains.first()
        val leafDer = first.first().asn1.toDer()
        require(chains.all { it.first().asn1.toDer().contentEquals(leafDer) }) {
            "DocRequests are not signed by one reader certificate"
        }
        AuthenticatedReader(
            chains = listOf(first),
            unauthenticatedDocRequests = request.docRequests.indices.filter { request.docRequests[it].readerAuth == null },
            deviceRequestInfoAuthenticated = request.deviceRequestInfo == null,
        )
    }

    private suspend fun verify(
        signature: CoseSign1<CoseHeaderLegacy, ByteArray>,
        detachedPayload: ByteArray
    ): KmmResult<CertificateChain> = catching {
        require(signature.isDetached) { "Reader authentication must use a detached payload" }
        val encodedChain = signature.header.certificateChain
            ?: throw IllegalArgumentException("Reader authentication has no x5chain")
        require(encodedChain.isNotEmpty()) { "Reader authentication has an empty x5chain" }
        val chain = encodedChain.map { bytes ->
            catching { Certificate.fromAsn1(bytes) }.getOrElse { cause ->
                throw IllegalArgumentException("Invalid reader authentication certificate", cause)
            }
        }
        val signer = chain.first().publicKey.coseKey
        verifySignature(signature, signer, byteArrayOf(), detachedPayload).getOrThrow()
        chain
    }
}

/** The result of [ReaderAuthenticationVerifier.authenticate]. */
data class AuthenticatedReader(
    /**
     * The certificate chains whose signatures over the request verify, in the order of the request, not empty: one
     * per `readerAuthAll` signature that verifies, or the one of the `readerAuth` of document requests.
     */
    val chains: List<CertificateChain>,
    /** The indices of the document requests no signature covers, which are not bound to the reader. */
    val unauthenticatedDocRequests: List<Int>,
    /**
     * Whether the `deviceRequestInfo` of the request, e.g. its use cases, is bound to the reader:
     * true without one, or with a `readerAuthAll` signature, whose `ReaderAuthenticationAll` contains
     * its `DeviceRequestInfoBytes` (ISO/IEC DIS 18013-5:2026, 12.5.4);
     * false if only the `readerAuth` of document requests authenticates the request, which does not cover it.
     */
    val deviceRequestInfoAuthenticated: Boolean,
)
