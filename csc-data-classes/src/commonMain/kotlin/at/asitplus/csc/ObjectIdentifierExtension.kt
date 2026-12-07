package at.asitplus.csc

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import io.github.aakira.napier.Napier


internal fun ObjectIdentifier.getSignAlgorithm(signAlgoParams: Asn1Element?): SignatureAlgorithm? =
    catchingUnwrapped {
        SignatureAlgorithm.fromAsn1(X509AlgorithmIdentifier(this, signAlgoParams)).also {
            require(it !is SignatureAlgorithm.Unknown)
            require(it.digest != Digest.SHA1)
        }
    }.getOrElse {
        Napier.w("Could not resolve signature algorithm for OID $this", it)
        null
    }

private val SignatureAlgorithm.digest: Digest?
    get() = when (this) {
        is EcdsaAlgorithm -> digest
        is RsaAlgorithm -> digest
        else -> null
    }

@Throws(Exception::class)
internal fun ObjectIdentifier?.getHashAlgorithm(signatureAlgorithm: SignatureAlgorithm? = null): Digest =
    this?.toDigest() ?: signatureAlgorithm?.digest
    ?: throw Exception("Unknown hashing algorithm defined with oid $this or signature algorithm $signatureAlgorithm")

/** Decodes this OID as a digest algorithm identifier, or `null` if no installed provider knows it. */
@OptIn(SignumInternals::class) // Signum 4 keeps Digest.Unknown internal, unlike SignatureAlgorithm.Unknown
internal fun ObjectIdentifier.toDigest(): Digest? =
    catchingUnwrapped { Digest.fromAsn1(X509AlgorithmIdentifier(this, null)) }.getOrNull()
        ?.takeUnless { it is Digest.Unknown }
