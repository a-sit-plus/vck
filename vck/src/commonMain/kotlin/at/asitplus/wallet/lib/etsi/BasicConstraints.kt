package at.asitplus.wallet.lib.etsi

import at.asitplus.awesn1.Asn1StructuralException
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.extn.BasicConstraints

// The companion's getter constructs a new OID; reuse it and its lazily encoded bytes across comparisons.
private val basicConstraintsOid = BasicConstraints.oid

/**
 * The `BasicConstraints` extension of this certificate, see
 * [RFC 5280, Section 4.2.1.9](https://datatracker.ietf.org/doc/html/rfc5280#section-4.2.1.9), or `null` when it carries
 * none.
 *
 * An end entity certificate legitimately has no `BasicConstraints` extension at all, which is why this is
 * nullable rather than defaulting to a non-CA value: "absent" and "present, saying not a CA" are different
 * statements, even though [isCertificateAuthority] treats both as "may not issue certificates".
 *
 * [BasicConstraints.pathLenConstraint] is not evaluated by [isTrustedBy], which validates a single hop and therefore
 * never traverses an intermediate.
 *
 * Requires `Signum.installPkix()`, see [at.asitplus.wallet.lib.LibraryInitializer.installSignum].
 *
 * @throws Asn1StructuralException if the extension is present more than once, or present but could not be decoded,
 * i.e. it is malformed or `Signum.installPkix()` has not been called. A certificate whose constraints cannot be read is
 * not silently treated as unconstrained.
 */
val Certificate.basicConstraints: BasicConstraints?
    get() {
        val matches = tbsCertificate.extensions.filter { it.oid == basicConstraintsOid }
        if (matches.isEmpty()) return null
        if (matches.size > 1) {
            throw Asn1StructuralException("More than one BasicConstraints extension in certificate")
        }
        return matches.single() as? BasicConstraints
            ?: throw Asn1StructuralException(
                "BasicConstraints extension could not be decoded: it is malformed, or Signum.installPkix() was not called"
            )
    }

/**
 * Whether this certificate may issue certificates, i.e. whether it asserts `BasicConstraints` with `cA` set,
 * see [RFC 5280, Section 4.2.1.9](https://datatracker.ietf.org/doc/html/rfc5280#section-4.2.1.9): "If the basic
 * constraints extension is not present [...] or the value of cA is not set to TRUE, then the certified public
 * key MUST NOT be used to verify certificate signatures."
 */
val Certificate.isCertificateAuthority: Boolean
    get() = basicConstraints?.ca == true
