package at.asitplus.wallet.lib.jws

import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.JwsHeader
import at.asitplus.signum.indispensable.pki.CertificateChain
import kotlinx.serialization.KSerializer

/**
 * How the header of a JWS references the key that signs it, see
 * [RFC 7515, Section 4.1](https://datatracker.ietf.org/doc/html/rfc7515#section-4.1): a header factory
 * ([JwsHeaderFactory]) puts it into the members of its header.
 */
sealed interface JwsKeyReference {
    /** The `jwk` member. */
    val jsonWebKey: JsonWebKey? get() = null

    /** The `kid` member. */
    val keyId: String? get() = null

    /** The `jku` member. */
    val jsonWebKeySetUrl: String? get() = null

    /** The `x5c` member. */
    val certificateChain: CertificateChain? get() = null

    /** The key itself, in `jwk`. */
    data class Jwk(override val jsonWebKey: JsonWebKey) : JwsKeyReference

    /** The key ID in `kid`, and the JWK Set it can be found in, in `jku`. */
    data class KeyId(
        override val keyId: String,
        override val jsonWebKeySetUrl: String? = null,
    ) : JwsKeyReference

    /** The certificate of the key (and the chain up to the trust anchor), in `x5c`. */
    data class X5c(override val certificateChain: CertificateChain) : JwsKeyReference

    /**
     * The verifier attestation of OpenID4VP 1.0, Section 5.9.3, in `jwt`, with the key it attests in `jwk`. Only a
     * [JwsHeaderOpenId4VpRequest] can carry it.
     */
    data class VerifierAttestation(
        val attestation: JwsCompact.Raw,
        override val jsonWebKey: JsonWebKey,
    ) : JwsKeyReference

    /** No reference at all, e.g. for the key binding JWT of an SD-JWT, whose key the credential holds. */
    data object None : JwsKeyReference
}

/** Creates the header [H] of a JWS to sign, and knows how to serialize it. */
interface JwsHeaderFactory<H : JwsHeader> {
    /** Serializes the headers this factory creates. */
    val headerSerializer: KSerializer<H>

    /**
     * The header for a JWS signed with [algorithm], typed [type], whose signing key the header references as [key].
     *
     * @throws IllegalArgumentException if [H] can not carry [key]
     */
    fun create(algorithm: JwsAlgorithm, type: String?, key: JwsKeyReference): H
}

/** Fails for the references only a [JwsHeaderOpenId4VpRequest] can carry. */
internal fun JwsKeyReference.requireCarriedBy(header: String): JwsKeyReference = apply {
    require(this !is JwsKeyReference.VerifierAttestation) {
        "A verifier attestation can not be carried by $header, only by JwsHeaderOpenId4VpRequest"
    }
}
