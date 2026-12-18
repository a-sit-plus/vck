package at.asitplus.wallet.lib.agent.validation.common

import at.asitplus.signum.indispensable.PublicKey

data class SubjectMatchingResult(
    val subject: String,
    val publicKey: PublicKey,
    val isSuccess: Boolean,
)