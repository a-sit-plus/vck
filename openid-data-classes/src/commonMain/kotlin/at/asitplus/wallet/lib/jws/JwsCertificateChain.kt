package at.asitplus.wallet.lib.jws

import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.josef.JwsHeader
import at.asitplus.signum.indispensable.pki.CertificateChain

/**
 * Parses the `x5c` of this header, which Signum keeps as DER bytes, leaf first, see
 * [RFC 7515, Section 4.1.6](https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.6). `null` if the header has no
 * `x5c`.
 *
 * Parsing establishes no trust: validate the chain against trust anchors before relying on it.
 *
 * @throws Throwable if the chain is empty or a certificate can not be decoded
 */
fun JwsHeader.parseCertificateChain(): CertificateChain? = certificateChain?.let { CertificateChain(it) }

/** The DER encodings of this chain, leaf first, as `x5c` carries them. */
internal fun CertificateChain.toDerList(): List<ByteArray> = map { it.asn1.toDer() }

/** Content equality of two `x5c` members. */
internal fun List<ByteArray>?.x5cEquals(other: List<ByteArray>?): Boolean =
    if (this == null || other == null) this === other
    else size == other.size && indices.all { this[it].contentEquals(other[it]) }

/** Content hash code of an `x5c` member, consistent with [x5cEquals]. */
internal fun List<ByteArray>?.x5cHashCode(): Int = this?.fold(1) { acc, it -> 31 * acc + it.contentHashCode() } ?: 0
