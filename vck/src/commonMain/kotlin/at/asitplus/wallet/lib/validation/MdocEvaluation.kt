package at.asitplus.wallet.lib.validation

import at.asitplus.catching
import at.asitplus.iso.IssuerSigned
import at.asitplus.iso.MobileSecurityObject
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.wallet.lib.agent.holderKey
import at.asitplus.wallet.lib.agent.isHolderBound
import at.asitplus.wallet.lib.agent.validation.TimeScope
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.TokenStatusInfo
import at.asitplus.wallet.lib.validation.CheckOutcome.Failed
import at.asitplus.wallet.lib.validation.CheckOutcome.Passed
import at.asitplus.wallet.mdl.MDL_DOCTYPE
import kotlinx.serialization.decodeFromByteArray

/**
 * Evaluates the `IssuerSigned` structure of an ISO mdoc (ISO/IEC 18013-5:2021, 9.3.1 *Inspection procedure for
 * issuer data authentication*): decodes it with its MSO, verifies `issuerAuth`, checks every supplied issuer-signed
 * item against the MSO (see [validateIssuerSignedItems]), holder binding by the MSO device key, and the validity of
 * the MSO. Trust anchors are selected by the MSO `docType`.
 *
 * Without an MSO nothing can be relied upon, so the credential fails parsing and time is never reported as timely.
 */
internal suspend fun evaluateIsoMdoc(
    input: CredentialValidationInput.IsoMdoc,
    signatureCheck: SignatureCheck,
    holderBinding: HolderBindingPolicy,
    context: CredentialValidationContext,
    timeScope: TimeScope,
): FormatEvaluation {
    val issuerSigned = catching { coseCompliantSerializer.decodeFromByteArray<IssuerSigned>(input.issuerSignedCbor) }
        .getOrElse { return FormatEvaluation.WithoutPrerequisites(Failed(it), issuerSignature = Passed) }
    return evaluateIssuerSigned(issuerSigned, signatureCheck, holderBinding, context, timeScope)
}

/** Evaluates a decoded [issuerSigned], e.g. of a `Document` in a presentation, see [evaluateIsoMdoc]. */
internal suspend fun evaluateIssuerSigned(
    issuerSigned: IssuerSigned,
    signatureCheck: SignatureCheck,
    holderBinding: HolderBindingPolicy,
    context: CredentialValidationContext,
    timeScope: TimeScope,
): FormatEvaluation {
    val mso = issuerSigned.issuerAuth.payload
        ?: return FormatEvaluation.WithoutPrerequisites(
            parsing = Failed(IllegalArgumentException("The issuerAuth carries no MSO")),
            issuerSignature = Passed,
        )
    val signature = signatureCheck.verify(issuerSigned.issuerAuth)
    if (signature.outcome != Passed)
        return FormatEvaluation.WithoutPrerequisites(Passed, signature.outcome)
    return FormatEvaluation.Evaluated(
        credentialIdentifier = mso.docType,
        certificateChain = signature.certificateChain,
        semantics = semanticsOf(
            expectedIdentifier(context.expectedCredentialIdentifier, listOf(mso.docType)),
            mso.checkKeyBoundIfMdl(),
        ),
        disclosedItems = validateIssuerSignedItems(issuerSigned, mso),
        holderBinding = holderBinding.check(context, mso.holderKey(), mso.isHolderBound()),
        timeliness = mso.validityPeriod.timeliness(timeScope),
        status = mso.status?.let { TokenStatusInfo.from(it) },
        credential = ValidatedCredential.IsoMdoc(issuerSigned),
    )
}

/** "An mDL shall be a key-bound mdoc", whatever the policy or the request require (ISO/IEC FDIS 18013-5:2026, 12.3). */
private fun MobileSecurityObject.checkKeyBoundIfMdl(): CheckOutcome =
    if (docType != MDL_DOCTYPE || isHolderBound()) Passed
    else Failed(IllegalArgumentException("The mDL is not bound to a device key"))
