package at.asitplus.wallet.ios

import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * Creates the `Duration` arguments of Kotlin constructors from seconds. Swift sees a `Duration` parameter as its raw
 * `Int64` encoding, not as a number of seconds, and a `Duration?` parameter as an opaque boxed object.
 */
object DurationBridge {
    /** For a `Duration` parameter, e.g. `timeLeeway` of `TimeScope`. */
    fun seconds(seconds: Double): Duration = seconds.seconds

    /** For a `Duration?` parameter, e.g. `expires` of `TokenResponseParameters`. */
    fun boxedSeconds(seconds: Double): Any = seconds.seconds
}
