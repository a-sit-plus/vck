package at.asitplus.wallet.lib.agent.validation.sdJwt

import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.josef.ConfirmationClaim

data class ConfirmationClaimMatchingResult(
    val confirmationClaim: ConfirmationClaim?,
    val publicKey: PublicKey,
    val isSuccess: Boolean,
)