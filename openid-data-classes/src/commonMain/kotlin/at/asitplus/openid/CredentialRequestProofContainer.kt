package at.asitplus.openid

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.JwsCompactRawStringSerializer
import at.asitplus.signum.indispensable.josef.typed
import at.asitplus.wallet.lib.jws.JwsHeaderOpenId4VciProof
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import at.asitplus.wallet.lib.jws.JwtPayloadKeyAttestation
import at.asitplus.wallet.lib.jws.JwtPayloadOpenId4VciProof
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class CredentialRequestProofContainer(
    /**
     * A JWT [RFC7519](https://datatracker.ietf.org/doc/html/rfc7519) is used for proof of possession.
     * When a `proofs` object is using a `jwt` proof type, it MUST include a `jwt` parameter with its value being a
     * non-empty array of JWTs, where each JWT is formed as defined in Appendix F.1.
     * See [jwtParsed].
     */
    @SerialName("jwt")
    val jwt: Set<@Serializable(JwsCompactRawStringSerializer::class) JwsCompact.Raw>? = null,

    /**
     * A JWT [RFC7519](https://datatracker.ietf.org/doc/html/rfc7519) representing a key attestation without using a
     * proof of possession of the cryptographic key material that is being attested.
     * When a `proofs` object is using an attestation proof type, the object MUST include an `attestation` parameter
     * with its value being an array that contains exactly one JWT that is formed as defined in Appendix D.1.
     * See [attestationParsed].
     */
    @SerialName("attestation")
    val attestation: Set<@Serializable(JwsCompactRawStringSerializer::class) JwsCompact.Raw>? = null,
) {

    val jwtParsed: Collection<JwsCompact<JwsHeaderOpenId4VciProof, JwtPayloadOpenId4VciProof>>? by lazy {
        jwt?.mapNotNull {
            catchingUnwrapped { it.typed<JwsHeaderOpenId4VciProof, JwtPayloadOpenId4VciProof>() }.getOrNull()
        }
    }

    val attestationParsed: Collection<JwsCompact<JwsHeaderRfc7515, JwtPayloadKeyAttestation>>? by lazy {
        attestation?.mapNotNull {
            catchingUnwrapped<JwsCompact<JwsHeaderRfc7515, JwtPayloadKeyAttestation>> { it.typed() }.getOrNull()
        }
    }
}