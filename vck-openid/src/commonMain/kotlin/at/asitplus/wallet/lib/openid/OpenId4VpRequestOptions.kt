package at.asitplus.wallet.lib.openid

import at.asitplus.data.NonEmptyList
import at.asitplus.data.NonEmptyList.Companion.toNonEmptyList
import at.asitplus.data.validation.third_party.kotlin.collections.requireIsNotNullOrEmpty
import at.asitplus.openid.OpenIdConstants
import at.asitplus.openid.OpenIdConstants.ResponseMode
import at.asitplus.openid.OpenIdConstants.VP_TOKEN
import at.asitplus.openid.OpenIdConstants.VerifierInfo.REGISTRATION_CERT_FORMAT
import at.asitplus.openid.TransactionData
import at.asitplus.openid.VerifierInfo
import at.asitplus.wallet.lib.RequestOptions
import at.asitplus.wallet.lib.data.CredentialPresentationRequest
import at.asitplus.wallet.lib.data.CredentialPresentationRequest.DCQLRequest
import at.asitplus.wallet.lib.data.CredentialPresentationRequest.IsoDeviceRetrieval
import com.benasher44.uuid.uuid4

enum class VerifierMetadataMode {
    AUTO,
    OMIT_IF_OUT_OF_BAND,
}

data class OpenId4VpRequestOptions(
    /**
     * Presentation mechanism to be used for requesting credentials.
     * Use [CredentialPresentationRequestBuilder] for simple requests.
     */
    val presentationRequest: CredentialPresentationRequest?,

    /**
     * Response mode to request, see [OpenIdConstants.ResponseMode],
     * by default [OpenIdConstants.ResponseMode.Fragment].
     * Setting this to any other value may require setting [responseUrl] too.
     */
    val responseMode: ResponseMode = ResponseMode.Fragment,

    /**
     * Response URL to set in the [at.asitplus.openid.AuthenticationRequestParameters.responseUrl],
     * required if [responseMode] is set to [OpenIdConstants.ResponseMode.DirectPost] or
     * [OpenIdConstants.ResponseMode.DirectPostJwt].
     */
    val responseUrl: String? = null,

    /**
     * Response type to set in [at.asitplus.openid.AuthenticationRequestParameters.responseType],
     * by default only `vp_token` (as per OpenID4VP spec, see [OpenIdConstants.VP_TOKEN]).
     * Note that support for requesting an `id_token` has been removed from this library.
     */
    val responseType: String = VP_TOKEN,

    /** Opaque value which will be returned by the OpenId Provider and also in [AuthnResponseResult]. */
    override val state: String = uuid4().toString(),

    /**
     * Non-empty array of strings, where each string is a base64url-encoded JSON object that contains a typed parameter
     * set with details about the transaction that the Verifier is requesting the End-User to authorize.
     */
    val transactionData: List<TransactionData>? = null,

    /**
     * REQUIRED when signed requests defined in Appendix A.3.2 are used with the
     * Digital Credentials API(DC API). A non-empty array of strings, each string representing an Origin of the Verifier
     * that is making the request. The Wallet MUST compare values in this parameter to the Origin to detect replay of
     * the request from a malicious Verifier. If the Origin does not match any of the entries in expected_origins,
     * the Wallet MUST return an error. This error SHOULD be an invalid_request error. This parameter is not for use in
     * unsigned requests and therefore a Wallet MUST ignore this parameter if it is present in an unsigned request.
     */
    val expectedOrigins: List<String>? = null,

    /**
     * OID4VP 1.0: OPTIONAL. A non-empty array of attestations about the Verifier relevant to the Credential Request.
     * These attestations MAY include Verifier metadata, policies, trust status, or authorizations.
     *
     * VC-K supports only the registration certificate (WRPRC) of the relying party as such an attestation: give it in
     * [registrationCertificate], which adds its `verifier_info` element. Elements given here are still sent.
     */
    @Deprecated(
        "VC-K supports only the registration certificate (WRPRC) as verifier_info: give it in registrationCertificate"
    )
    val verifierInfo: NonEmptyList<VerifierInfo>? = null,

    /**
     * Whether the client_id should be added to the request. Required for DC API:
     * The client_id parameter MUST be omitted in unsigned requests defined in Appendix A.3.1.
     * The client_id parameter MUST be present in signed requests defined in Appendix A.3.2, as it communicates to the
     * Wallet which Client Identifier Prefix and Client Identifier to use when authenticating the client through
     * verification of the request signature or retrieving client metadata.
     */
    val populateClientId: Boolean = true,

    /**
     * Controls whether verifier metadata should be embedded in the authentication request.
     *
     * [VerifierMetadataMode.OMIT_IF_OUT_OF_BAND] may be used when the Wallet already knows the verifier metadata
     * through another mechanism, e.g., a profile-specific static configuration.
     */
    val verifierMetadataMode: VerifierMetadataMode = VerifierMetadataMode.AUTO,

    /**
     * ISO/IEC 18013-5:2026 `euWrprc`: The CBOR-encoded, COSE-signed registration certificate (WRPRC) of the
     * relying party, set in the [at.asitplus.iso.DocRequestInfo] of every document request of an
     * ISO/IEC 18013-7 Annex C request, see [DcApiCreationOptions.Iso180137AnnexC].
     */
    @Deprecated(
        "Give the WRPRC in registrationCertificate, for OpenID4VP and ISO/IEC 18013-7 Annex C",
        ReplaceWith("registrationCertificate = RelyingPartyRegistrationCertificate(cwt = euWrprc)"),
    )
    val euWrprc: ByteArray? = null,

    /**
     * The registration certificate (WRPRC) of the relying party: its JWT is sent in `verifier_info` of an OpenID4VP
     * request, its CWT in `euWrprc` of an ISO/IEC 18013-7 Annex C request, see [RelyingPartyRegistrationCertificate].
     * Requesting over a protocol without its encoding fails, instead of sending the request without the WRPRC.
     */
    val registrationCertificate: RelyingPartyRegistrationCertificate? = null,
) : RequestOptions {

    init {
        @Suppress("DEPRECATION") val credentialIds = when (presentationRequest) {
            is DCQLRequest -> presentationRequest.dcqlQuery
                .credentials.map { it.id.string }

            // Transaction Data and Verifier Info for credentials not supported for Device Retrieval
            is IsoDeviceRetrieval -> setOf()
            null -> setOf()
        }.toSet()
        if (!transactionData.isNullOrEmpty()) {
            // OpenID4VP 1.0, 5.1: credential_ids is a "Non-empty array of strings", checked per entry, as an empty one
            // would vanish among the IDs of the others
            require(transactionData.all { it.credentialIds.isNotEmpty() }) {
                "credential_ids of every transaction data must be non-empty"
            }
            val transactionIds = transactionData.map { it.credentialIds.toList() }.flatten().toSet()
            // OpenID4VP 1.0, 5.1: credential_ids are "each referencing a Credential requested by the Verifier that can
            // be used to authorize this transaction", so other requested credentials, e.g. optional ones, may be absent
            require(credentialIds.containsAll(transactionIds)) {
                "credential_ids of transaction data reference no credential query: ${transactionIds - credentialIds}"
            }
            // OpenID4VP 1.0, IETF SD-JWT VC, "Transaction Data": Wallets MUST reject transaction data whose
            // referenced credential query does not require cryptographic holder binding.
            if (presentationRequest is DCQLRequest) {
                val queriesById = presentationRequest.dcqlQuery.credentials.associateBy { it.id.string }
                val unboundQueryIds = transactionData.flatMap { data ->
                    data.credentialIds.filter { id -> !queriesById.getValue(id).requireCryptographicHolderBinding }
                }.toSet()
                require(unboundQueryIds.isEmpty()) {
                    "Transaction data reference credential queries that do not require cryptographic holder binding: $unboundQueryIds"
                }
            }
        }
        // OpenID4VP 1.0, 5.1: credential_ids of verifier_info, if present, are "A non-empty array of strings each
        // referencing a Credential requested by the Verifier for which the attestation is relevant"
        @Suppress("DEPRECATION")
        verifierInfo?.forEach { info ->
            val infoIds = info.credentialIds ?: return@forEach
            require(infoIds.isNotEmpty()) { "credential_ids of verifier_info must be non-empty if present" }
            require(credentialIds.containsAll(infoIds)) {
                "credential_ids of verifier_info reference no credential query: ${infoIds - credentialIds}"
            }
        }
        if (registrationCertificate != null) {
            @Suppress("DEPRECATION")
            require(verifierInfo.orEmpty().none { it.format.equals(REGISTRATION_CERT_FORMAT, ignoreCase = true) }) {
                "Give the WRPRC either in registrationCertificate or in verifierInfo, not in both"
            }
            @Suppress("DEPRECATION")
            require(euWrprc == null || registrationCertificate.cwt == null) {
                "Give the CWT of the WRPRC either in registrationCertificate or in euWrprc, not in both"
            }
            // only DC API requests may be offered over ISO/IEC 18013-7 Annex C too, see DcApiVerifier
            require(isAnyDcApi || registrationCertificate.jwt != null) {
                "An OpenID4VP request needs the JWT of the WRPRC"
            }
        }
        if (isAnyDcApi) {
            require(isDcql || isDeviceRetrieval) { "DC API only supports DCQL or DeviceRetrieval" }
            if (populateClientId) {
                // should be a signed DC API request if client_id has to be assigned
                expectedOrigins.requireIsNotNullOrEmpty { "Expected origins must be set for DC API" }
            }
        } else {
            require(populateClientId) { "client_id should be set for anything but (unsigned) DC API requests" }
        }
        if (verifierMetadataMode == VerifierMetadataMode.OMIT_IF_OUT_OF_BAND) {
            require(!responseMode.requiresEncryption) {
                "verifier metadata cannot be omitted for encrypted response modes without any key distribution mechanism"
            }
        }
    }

    val isDcql: Boolean
        get() = presentationRequest is DCQLRequest

    val isDeviceRetrieval: Boolean
        get() = presentationRequest is IsoDeviceRetrieval

    val isAnyDirectPost: Boolean
        get() = (responseMode == ResponseMode.DirectPost) ||
                (responseMode == ResponseMode.DirectPostJwt)

    val isAnyDcApi: Boolean
        get() = responseMode == ResponseMode.DcApi || responseMode == ResponseMode.DcApiJwt

    /** The CWT of the WRPRC, from [registrationCertificate] or the deprecated [euWrprc]. */
    internal val registrationCertificateCwt: ByteArray?
        @Suppress("DEPRECATION")
        get() = registrationCertificate?.cwt ?: euWrprc

    /** The `verifier_info` of an OpenID4VP request: [verifierInfo], and the element of [registrationCertificate]. */
    internal val verifierInfoWithRegistrationCertificate: NonEmptyList<VerifierInfo>?
        @Suppress("DEPRECATION")
        get() = (verifierInfo.orEmpty() + listOfNotNull(registrationCertificate?.verifierInfo))
            .takeIf { it.isNotEmpty() }?.toNonEmptyList()

}
