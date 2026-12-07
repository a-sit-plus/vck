package at.asitplus.wallet.lib.agent

import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.pki.leaf
import at.asitplus.wallet.lib.etsi.isIssuerOf
import at.asitplus.wallet.lib.etsi.isTrustedBy
import at.asitplus.wallet.lib.etsi.isValidAt
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * A fixed list of certificates of trusted issuers, e.g. extracted from an ETSI trust list with
 * [at.asitplus.wallet.lib.etsi.LoTEFilterService].
 *
 * Used by [at.asitplus.wallet.lib.jws.VerifyJwsObjectTrustedCertificate] and
 * [at.asitplus.wallet.lib.cbor.VerifyCoseSignatureTrustedCertificate] to decide whether the certificate
 * transported with a credential or token belongs to an issuer we trust.
 */
fun interface TrustedCertificates {
    suspend operator fun invoke(): Set<Certificate>
}

/**
 * Extracts the signing certificate, i.e. the [leaf], from this certificate chain, and requires it to be trusted:
 * either the signing certificate itself is listed in [trustedIssuers], or it was issued by a listed certificate.
 * The signing certificate, and its issuer when applicable, must be valid at [at], see [isTrustedBy].
 *
 * The certificate of the trust anchor must be known out-of-band, so no certificate from [trustedIssuers] may
 * appear in this chain, except as its last certificate, which is then ignored, and the signing certificate must not
 * be self-signed. The anchor must also assert
 * `BasicConstraints` with `cA` set, see [isTrustedBy] and
 * [at.asitplus.wallet.lib.etsi.isCertificateAuthority].
 *
 * Unless [allowDirectTrust] is disabled, one case is exempt from all of those rules: a signing certificate that is
 * itself contained in [trustedIssuers], regardless of whether it is self-signed or CA-issued, and of the certificates
 * transported with it. This directly listed certificate verifies the signed object, not another certificate, so it
 * need not be a CA.
 *
 * @return the signing certificate, for use in signature verification
 */
// ponytail: single hop only, so we don't build a certificate path and never evaluate pathLenConstraint, and we
// don't evaluate keyUsage -- revisit with the typed extensions and path validation of Signum's PKIX module
suspend fun CertificateChain?.requireTrustedSigningCertificate(
    trustedIssuers: TrustedCertificates,
    at: Instant = Clock.System.now(),
    /** Whether a signing certificate contained in [trustedIssuers] counts as directly trusted. */
    allowDirectTrust: Boolean = true,
): Certificate {
    val transported = this?.takeIf { it.isNotEmpty() }
        ?: throw IllegalArgumentException("No certificate transported with the signed object")
    val signingCertificate = transported.leaf
    val trusted = trustedIssuers()
    require(trusted.isNotEmpty()) { "No trusted issuer certificates" }
    require(signingCertificate.isValidAt(at)) { "Signing certificate is not valid at $at" }

    // Compare the full certificate, not just its key: a listed signer does not confer trust on other
    // certificates sharing that key. DER comparison also works when the transported certificate was decoded anew.
    fun isListed(certificate: Certificate) = trusted.any {
        it.asn1.toDer().contentEquals(certificate.asn1.toDer())
    }
    // A transported anchor confers no trust, as it is compared to the listed ones anyway, so tolerate it at the end
    // of the chain, where signers transporting it put it
    val chain = if (transported.size > 1 && isListed(transported.last())) transported.dropLast(1) else transported
    // A listed signer is trusted itself, so the certificates transported with it, e.g. its issuer, confer nothing
    val isDirectlyTrusted = allowDirectTrust && isListed(signingCertificate)
    if (!isDirectlyTrusted) {
        require(chain.none(::isListed)) {
            "The certificate of the trust anchor must only be transported as the last one of the chain"
        }
        val isSelfSigned = signingCertificate.isIssuerOf(signingCertificate).isSuccess
        require(!isSelfSigned) { "The signing certificate must not be self-signed" }
        signingCertificate.isTrustedBy(trusted.toList(), at).getOrThrow()
    }
    return signingCertificate
}
