package at.asitplus.wallet.lib.agent

import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.iso.DocRequestId
import at.asitplus.wallet.lib.data.MdocClaimReference

@ConsistentCopyVisibility
data class IsoPresentationParameters private constructor(
    val credential: SubjectCredentialStore.StoreEntry.Iso,
    val claims: Collection<MdocClaimReference>,
    val zkMetadata: ZkMetadata?,
    /**
     * The document request [credential] is presented for, if the `DeviceRequest` has use cases, and `null` otherwise,
     * also for other requests. The returned document names it in its `docRequestIds`, which is mandatory in a
     * `DeviceResponse` of version 1.1 (ISO/IEC FDIS 18013-5:2026, 9.3.3).
     */
    val docRequestId: DocRequestId?,
) {
    companion object {
        fun create(
            credential: SubjectCredentialStore.StoreEntry.Iso,
            claims: Collection<MdocClaimReference>,
            zkMetadata: ZkMetadata? = null,
            docRequestId: DocRequestId? = null,
        ): KmmResult<IsoPresentationParameters> = catching {
            if (zkMetadata?.isCompatibleWith(credential) == false) {
               throw PresentationException("Metadata incompatible with credential")
            }
            IsoPresentationParameters(credential, claims, zkMetadata, docRequestId)
        }
    }
}