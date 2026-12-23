package at.asitplus.wallet.lib.agent

import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.iso.DeviceResponse
import at.asitplus.iso.ItemsRequest
import at.asitplus.iso.itemsRequest
import at.asitplus.openid.QesApprovalRequest
import at.asitplus.openid.TransactionDataBase64Url
import at.asitplus.openid.dcql.DCQLCredentialQueryMatchingResult
import at.asitplus.openid.dcql.DCQLCredentialQueryIdentifier
import at.asitplus.openid.dcql.DCQLCredentialSubmissionOption
import at.asitplus.openid.dcql.DCQLIsoMdocZkCredentialQuery
import at.asitplus.openid.dcql.DCQLQuery
import at.asitplus.openid.toTransactionData
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.wallet.lib.agent.SubjectCredentialStore.StoreEntry
import at.asitplus.wallet.lib.data.CredentialPresentation
import at.asitplus.wallet.lib.procedures.iso.DeviceRequestAdapter
import kotlinx.serialization.encodeToByteArray

private typealias QesApprovalSubmission = Pair<DCQLCredentialQueryIdentifier, Int>

/** Resolves and validates holder submissions before creating their format-specific response artifacts. */
internal class PresentationResponseCreator(
    private val verifiablePresentationFactory: VerifiablePresentationFactory,
) {

    suspend fun create(
        request: PresentationRequestParameters,
        credentialPresentation: CredentialPresentation,
    ): KmmResult<PresentationResponseParameters> = catching {
        when (credentialPresentation) {
            is CredentialPresentation.DCQLPresentation ->
                createDcqlResponse(request, credentialPresentation)

            is CredentialPresentation.IsoDeviceRetrievalPresentation ->
                createDeviceResponse(request, credentialPresentation)
        }
    }

    private suspend fun createDcqlResponse(
        request: PresentationRequestParameters,
        presentation: CredentialPresentation.DCQLPresentation,
    ): PresentationResponseParameters.DCQLParameters {
        val dcqlQuery = presentation.presentationRequest.dcqlQuery
        val credentialSubmissions = presentation.credentialQuerySubmissions

        DCQLQuery.Procedures.checkCredentialSetQueryRequirements(
            credentialSubmissions = credentialSubmissions.keys,
            requestedCredentialSetQueries = dcqlQuery.requestedCredentialSetQueries,
        ).getOrThrow()

        val approvals = selectQesApprovals(request.transactionData, dcqlQuery, credentialSubmissions)
        val presentations = credentialSubmissions.mapValues { (queryId, submissions) ->
            val query = dcqlQuery.credentials.first { it.id == queryId }
            if (!query.multiple && submissions.size != 1) {
                throw IllegalArgumentException(
                    "Credential query ${query.id} does not allow multiple submission, but ${submissions.size} were provided."
                )
            }
            submissions.mapIndexed { submissionIndex, submission ->
                val credential = submission.credential
                val zkMetadata = when (query) {
                    is DCQLIsoMdocZkCredentialQuery -> ZkMetadata.IsoMdocZk(query.meta.zkSystemType.toZkRequest())
                    else -> null
                }

                val qesApprovalTransactionData = listOfNotNull(approvals[queryId to submissionIndex])

                when (credential) {
                    is StoreEntry.Vc -> if (!query.requireCryptographicHolderBinding) {
                        // Presented as a whole, its claims are not selectively disclosable (OpenID4VP 1.0, 6.4.1).
                        CreatePresentationResult.VcJws(credential.vcSerialized)
                    } else {
                        createWithFactory(
                            request = request,
                            credential = credential,
                            disclosedAttributes = submission.matchingResult,
                            qesApprovalTransactionData = qesApprovalTransactionData,
                            zkMetadata = zkMetadata,
                        )
                    }

                    is StoreEntry.SdJwt, is StoreEntry.Iso -> {
                        // Without a KB-JWT or device authentication, the factory rejects transaction data naming this
                        // query. Keep only the transaction data relevant to this unbound credential.
                        val transactionData = if (credential.isHolderBound()) {
                            request.transactionData
                        } else {
                            request.transactionData.namingQuery(queryId)
                        }
                        createWithFactory(
                            request = request,
                            credential = credential,
                            disclosedAttributes = submission.matchingResult,
                            qesApprovalTransactionData = qesApprovalTransactionData,
                            zkMetadata = zkMetadata,
                            transactionData = transactionData,
                        )
                    }
                }
            }
        }

        return PresentationResponseParameters.DCQLParameters(presentations)
    }

    private suspend fun createWithFactory(
        request: PresentationRequestParameters,
        credential: StoreEntry,
        disclosedAttributes: DCQLCredentialQueryMatchingResult,
        qesApprovalTransactionData: List<TransactionDataBase64Url>,
        zkMetadata: ZkMetadata?,
        transactionData: List<TransactionDataBase64Url>? = request.transactionData,
    ): CreatePresentationResult = verifiablePresentationFactory.createVerifiablePresentation(
        request = request.copy(
            transactionData = transactionData,
            qesApprovalTransactionData = qesApprovalTransactionData,
        ),
        credential = credential,
        disclosedAttributes = disclosedAttributes,
        zkMetadata = zkMetadata,
    ).getOrThrow()

    /**
     * OpenID4VP 1.0 section 5.1 requires one authorizing credential per transaction, even when credential_ids
     * lists alternatives. Select one submitted credential in DCQL request order before any signatures are made.
     * Prefer an unused submission, reassigning earlier approvals to another alternative when necessary, since
     * each qesApproval field carries one digest. Preserve the original encoded data for the format-specific hash input.
     */
    private fun selectQesApprovals(
        transactionData: List<TransactionDataBase64Url>?,
        query: DCQLQuery,
        submissions: Map<DCQLCredentialQueryIdentifier, List<DCQLCredentialSubmissionOption<StoreEntry>>>,
    ): Map<QesApprovalSubmission, TransactionDataBase64Url> {
        val approvals = findQesApprovals(transactionData)
        if (approvals.isEmpty()) return emptyMap()

        val candidates = approvals.map { (_, approval) ->
            findQesApprovalCandidates(approval, query, submissions)
        }
        val selected = assignQesApprovals(candidates)
        return selected.mapValues { (_, approvalIndex) -> approvals[approvalIndex].first }
    }

    /** Those of these transaction data that name [queryId] in their `credential_ids`, `null` if none. */
    private fun List<TransactionDataBase64Url>?.namingQuery(
        queryId: DCQLCredentialQueryIdentifier,
    ): List<TransactionDataBase64Url>? =
        orEmpty().filter { queryId.string in it.toTransactionData().credentialIds }.ifEmpty { null }

    private fun findQesApprovals(
        transactionData: List<TransactionDataBase64Url>?,
    ): List<Pair<TransactionDataBase64Url, QesApprovalRequest>> = transactionData.orEmpty().mapNotNull { encoded ->
        (encoded.toTransactionData() as? QesApprovalRequest)?.let { encoded to it }
    }

    private fun findQesApprovalCandidates(
        approval: QesApprovalRequest,
        query: DCQLQuery,
        submissions: Map<DCQLCredentialQueryIdentifier, List<DCQLCredentialSubmissionOption<StoreEntry>>>,
    ): List<QesApprovalSubmission> {
        val queryIds = query.credentials.map { it.id.string }.toSet()
        if (approval.credentialIds.isEmpty()) {
            throw PresentationException("QES approval credential_ids must be present and non-empty for DCQL")
        }
        if (!queryIds.containsAll(approval.credentialIds)) {
            throw PresentationException("QES approval credential_ids references an unknown DCQL query")
        }

        return query.credentials.filter { it.id.string in approval.credentialIds }
            .flatMap { credentialQuery ->
                submissions[credentialQuery.id].orEmpty().mapIndexedNotNull { index, submission ->
                    when (submission.credential) {
                        is StoreEntry.SdJwt, is StoreEntry.Iso -> credentialQuery.id to index
                        else -> null
                    }
                }
            }.also {
                if (it.isEmpty()) {
                    throw PresentationException("No selected credential can authorize the QES approval")
                }
            }
    }

    private fun assignQesApprovals(
        candidates: List<List<QesApprovalSubmission>>,
    ): Map<QesApprovalSubmission, Int> {
        val selected = mutableMapOf<QesApprovalSubmission, Int>()
        candidates.indices.forEach { index ->
            if (!tryAssignQesApproval(index, candidates, selected, mutableSetOf())) {
                throw PresentationException("Only one qesApprovalRequest may be presented per credential submission")
            }
        }
        return selected
    }

    private fun tryAssignQesApproval(
        approvalIndex: Int,
        candidates: List<List<QesApprovalSubmission>>,
        selected: MutableMap<QesApprovalSubmission, Int>,
        visited: MutableSet<QesApprovalSubmission>,
    ): Boolean {
        for (target in candidates[approvalIndex].sortedBy { it in selected }) {
            if (!visited.add(target)) continue
            val previous = selected[target]
            if (previous == null || tryAssignQesApproval(previous, candidates, selected, visited)) {
                selected[target] = approvalIndex
                return true
            }
        }
        return false
    }

    private suspend fun createDeviceResponse(
        request: PresentationRequestParameters,
        presentation: CredentialPresentation.IsoDeviceRetrievalPresentation,
    ): PresentationResponseParameters.DeviceRetrievalParameters {
        val deviceRequest = presentation.presentationRequest.deviceRequest
        val submissions = presentation.docRequestSubmissions
        val selectedCredentials =
            DeviceRequestAdapter(deviceRequest).createPresentationParameters(submissions).getOrThrow()
        val result = verifiablePresentationFactory.createVerifiablePresentation(
            request = request,
            isoPresentationParameters = selectedCredentials,
        ).getOrThrow()
        result.deviceResponse.checkMaximumSize(submissions.keys.map { deviceRequest.itemsRequest(it) })
        return PresentationResponseParameters.DeviceRetrievalParameters(result.deviceResponse)
    }

    /**
     * Fails if this response is larger than the smallest `maximumResponseSize` of the [answered] document requests,
     * "the value in bytes of the unencrypted DeviceResponse", as "The mdoc is recommended to not send a DeviceResponse
     * that exceeds the value" (ISO/IEC FDIS 18013-5:2026, 9.2.4.5).
     */
    private fun DeviceResponse.checkMaximumSize(answered: List<ItemsRequest>) {
        val maximum = answered.mapNotNull { it.requestInfo?.maximumResponseSize }.minOrNull() ?: return
        val size = coseCompliantSerializer.encodeToByteArray(this).size.toUInt()
        if (size > maximum)
            throw PresentationException("The device response has $size bytes, but the verifier accepts only $maximum")
    }

}
