package at.asitplus.wallet.sdjwt

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Whether credentials of a type are bound to a key of the holder, i.e. whether the holder has to prove possession of
 * that key to present them.
 *
 * Nothing protects a credential without a holder key from being copied, and presented by anyone. Verifiers can also link
 * its presentations, as each one contains the same signature of the issuer.
 */
@Serializable
enum class HolderKeyBinding {
    /** Every credential is bound to a holder key. */
    @SerialName("required")
    REQUIRED,

    /** A credential is bound to a holder key if the holder provides one. */
    @SerialName("optional")
    OPTIONAL,

    /** No credential is bound to a holder key. */
    @SerialName("none")
    NONE,
}
