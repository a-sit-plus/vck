package at.asitplus.wallet.lib.extensions

import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.extn.AuthorityKeyIdentifier
import at.asitplus.signum.indispensable.pki.extn.SubjectKeyIdentifier
import at.asitplus.signum.indispensable.pki.findExtension

/**
 * The key identifier of the subject key identifier extension of this certificate, or `null` if it has none or it can
 * not be parsed (RFC 5280, 4.2.1.2: `SubjectKeyIdentifier ::= KeyIdentifier`, `KeyIdentifier ::= OCTET STRING`).
 *
 * Certificates this certificate issues carry it as their authority key identifier: "the value of the subject key
 * identifier MUST be the value placed in the key identifier field of the authority key identifier extension
 * (Section 4.2.1.1) of certificates issued by the subject of this certificate" (ibid.).
 *
 * Requires `Signum.installPkix()`, see [at.asitplus.wallet.lib.LibraryInitializer.installSignum].
 */
val Certificate.subjectKeyIdentifier: ByteArray?
    get() = findExtension<SubjectKeyIdentifier>()?.keyIdentifier

/**
 * The key identifier of the authority key identifier extension of this certificate, or `null` if it has none, it has
 * only the issuer and serial number of the issuing certificate, or it can not be parsed (RFC 5280, 4.2.1.1:
 * `keyIdentifier [0] KeyIdentifier OPTIONAL`). It is the [subjectKeyIdentifier] of the certificate that issued this
 * one.
 *
 * Requires `Signum.installPkix()`, see [at.asitplus.wallet.lib.LibraryInitializer.installSignum].
 */
internal val Certificate.authorityKeyIdentifier: ByteArray?
    get() = findExtension<AuthorityKeyIdentifier>()?.keyIdentifier
