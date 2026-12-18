package at.asitplus.wallet.lib.cbor

import at.asitplus.catchingUnwrapped
import at.asitplus.iso.CoseHeaderLegacy
import at.asitplus.signum.indispensable.cosef.CoseContentType
import at.asitplus.signum.indispensable.cosef.CoseHeader
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.wallet.lib.extensions.authorityKeyIdentifier

/**
 * The `x5chain` of this COSE structure (RFC 9360, 2), from its protected or its unprotected header, DER-encoded in
 * either. ISO/IEC DIS 18013-5:2026 puts the one of an `IssuerAuth` into the unprotected header, but "An mdoc reader
 * should support the presence of the x5chain element in the protected header" (12.3.4). A structure with a chain in
 * both headers does not decode at all (RFC 9052, 3).
 *
 * Fails if a certificate can not be decoded.
 */
internal fun CoseSign1<CoseHeader, *>.certificateChain(): CertificateChain? =
    header.certificateChain?.takeIf { it.isNotEmpty() }?.map { Certificate.fromAsn1(it) }

/**
 * The key identifiers of the authority key identifiers of the certificates in the [certificateChain] of this COSE
 * structure, e.g. of the `IssuerAuth` of an mdoc, which DCQL `trusted_authorities` of type `aki` (OpenID4VP 1.0,
 * 6.1.1) and ISO `issuerIdentifiers` (ISO/IEC DIS 18013-5:2026, 10.2.4) match in the wallet. Empty without a chain, or
 * if it can not be read, so that nothing matches. Not authenticated, as the `x5chain` of an `IssuerAuth` is not signed:
 * a verifier matches the [at.asitplus.wallet.lib.validation.ValidatedCredential.issuerChain] instead.
 */
internal fun CoseSign1<CoseHeader, *>.authorityKeyIdentifiers(): List<ByteArray> =
    catchingUnwrapped { certificateChain() }.getOrNull().orEmpty().mapNotNull { it.authorityKeyIdentifier }

/**
 * The media type in the `typ` (RFC 9596) of this COSE structure if it is in the protected header, `null` if it is
 * missing or only in the unprotected one, as a type that is not signed can not be relied on. Also `null` for a CoAP
 * content format, as VC-K expects media types only.
 */
internal val CoseSign1<CoseHeader, *>.protectedType: String?
    get() = (header.type as? CoseContentType.MediaType)?.value
        .takeIf { CoseHeaderLegacy.LABEL_TYPE !in unprotectedLabels }
