package at.asitplus.wallet.lib.openid

import at.asitplus.signum.indispensable.sign.UserInitiatedCancellation

/** The user's cancellation of a signature, e.g. of unlocking the key, in [this] or its causes; `null` if none. */
internal fun Throwable.getUserSignatureCancellationException(): UserInitiatedCancellation? {
    var current: Throwable? = this
    while (current != null) {
        if (current is UserInitiatedCancellation) {
            return current
        }
        current = current.cause
    }
    return null
}
