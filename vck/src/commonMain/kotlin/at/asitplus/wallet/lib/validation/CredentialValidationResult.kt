package at.asitplus.wallet.lib.validation

import at.asitplus.iso.IssuerSigned
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.wallet.lib.agent.SdJwtDecoded
import at.asitplus.wallet.lib.agent.SubjectCredentialStore
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation
import at.asitplus.wallet.lib.data.SelectiveDisclosureItem
import at.asitplus.wallet.lib.data.VerifiableCredentialJws
import at.asitplus.wallet.lib.data.VerifiableCredentialSdJwt
import at.asitplus.wallet.lib.extensions.authorityKeyIdentifier
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import at.asitplus.wallet.lib.jws.SdJwtSigned
import kotlinx.serialization.json.JsonObject
import kotlin.jvm.JvmOverloads

/**
 * A credential that passed every check its validation policy requires.
 */
sealed interface ValidatedCredential {
    /**
     * The certificates of the issuer that the validation vouches for, whose authority key identifiers DCQL
     * `trusted_authorities` of type `aki` (OpenID4VP 1.0, 6.1.1) and ISO `issuerIdentifiers` (ISO/IEC DIS
     * 18013-5:2026, 10.2.4) match: the path of the transported chain the issuer trust check authenticated, i.e. the
     * signing certificate alone if it is listed itself, as the certificates transported with it are then not checked,
     * see [TrustPolicy.RequireAuthorizedSigner]. Under [TrustPolicy.IntegrityOnly], the whole transported chain, as
     * the issuer is not checked at all then. `null` without a chain.
     */
    val issuerChain: CertificateChain?

    data class VcJwt @JvmOverloads constructor(
        /** The VC-JWT as received, with its JWS header, e.g. the `x5c` its signature was verified with. */
        val signed: JwsCompact<JwsHeaderRfc7515, VerifiableCredentialJws>,
        override val issuerChain: CertificateChain? = null,
    ) : ValidatedCredential {
        /** The payload of [signed]. */
        val credential: VerifiableCredentialJws get() = signed.payload
    }

    data class SdJwtVc @JvmOverloads constructor(
        val credential: VerifiableCredentialSdJwt,
        /** The SD-JWT with every supplied disclosure applied. */
        val decoded: SdJwtDecoded,
        override val issuerChain: CertificateChain? = null,
    ) : ValidatedCredential {
        @Deprecated("Read the SD-JWT from its decoded view", ReplaceWith("decoded.sdJwtSigned"))
        val sdJwtSigned: SdJwtSigned get() = decoded.sdJwtSigned

        @Deprecated("Read the claims from the decoded view", ReplaceWith("decoded.reconstructedJsonObject"))
        val reconstructedJsonObject: JsonObject get() = decoded.reconstructedJsonObject

        @Deprecated("Read the disclosures from the decoded view", ReplaceWith("decoded.validDisclosures"))
        val disclosures: Map<String, SelectiveDisclosureItem> get() = decoded.validDisclosures
    }

    data class IsoMdoc @JvmOverloads constructor(
        val issuerSigned: IssuerSigned,
        override val issuerChain: CertificateChain? = null,
    ) : ValidatedCredential
}

/** This credential with [chain] as its [ValidatedCredential.issuerChain]. */
internal fun ValidatedCredential.withIssuerChain(chain: CertificateChain?): ValidatedCredential = when (this) {
    is ValidatedCredential.VcJwt -> copy(issuerChain = chain)
    is ValidatedCredential.SdJwtVc -> copy(issuerChain = chain)
    is ValidatedCredential.IsoMdoc -> copy(issuerChain = chain)
}

/** The authority key identifiers of the [ValidatedCredential.issuerChain] of this credential. */
internal val ValidatedCredential.authorityKeyIdentifiers: List<ByteArray>
    get() = issuerChain.orEmpty().mapNotNull { it.authorityKeyIdentifier }

/** The representation of this credential. */
val ValidatedCredential.representation: CredentialRepresentation
    get() = when (this) {
        is ValidatedCredential.VcJwt -> CredentialRepresentation.PLAIN_JWT
        is ValidatedCredential.SdJwtVc -> CredentialRepresentation.SD_JWT
        is ValidatedCredential.IsoMdoc -> CredentialRepresentation.ISO_MDOC
    }

/**
 * The [report] of validating a credential, and the [credential] if it has been accepted.
 * An unverified value is never exposed as validated: [credential] is present if and only if the report is accepted.
 */
data class CredentialValidationResult @JvmOverloads constructor(
    val report: ValidationReport,
    val credential: ValidatedCredential?,
    /**
     * The credential whatever the decision of [report], if every check no policy relaxes passed, see
     * [isIntactCredential]: it can be parsed, the issuer signed it, it is of the expected type, every disclosed item
     * is intact, and it is bound to the holder if required. But its issuer may not be trusted, it may be expired or
     * revoked, or miss claims its type requires. Use it only to continue after showing the report to the user, e.g.
     * to store a credential the user accepts nonetheless, never as an accepted credential.
     */
    val unacceptedCredential: ValidatedCredential? = credential,
) {
    init {
        require(report.checks is CredentialChecks) { "Report has to be a credential report" }
        require((credential != null) == (report.decision == ValidationDecision.ACCEPTED)) {
            "A credential is present if and only if the report is accepted"
        }
        require(credential == null || credential == unacceptedCredential) {
            "An accepted credential is the unaccepted credential too"
        }
        require(unacceptedCredential == null || report.isIntactCredential()) {
            "An unaccepted credential is only present for an intact credential"
        }
    }
}

/**
 * The [validation] of a credential to store, and the [storedEntry] if it has been stored: because it has been
 * accepted, or because the user accepted its report, see [CredentialValidationResult.unacceptedCredential].
 */
data class CredentialStorageResult(
    val validation: CredentialValidationResult,
    val storedEntry: SubjectCredentialStore.StoreEntry?,
) {
    init {
        require(storedEntry == null || validation.unacceptedCredential != null) {
            "Only an accepted or intact credential is stored"
        }
    }
}
