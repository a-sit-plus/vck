package at.asitplus.wallet.lib.agent

import at.asitplus.iso.ElementValue
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.wallet.lib.data.LocalDateOrInstant
import at.asitplus.wallet.lib.data.LocalDateOrInstantSerializer
import kotlinx.datetime.LocalDate

/**
 * The ISO mdoc data element value of a [ClaimToBeIssued.value] of a test, for the types the tests issue. Throws for
 * other types, as VC-K has no generic encoding of `Any`.
 */
internal fun testElementValue(value: Any): CborRaw = when (value) {
    is String -> ElementValue.text(value)
    is Boolean -> ElementValue.bool(value)
    is Int -> ElementValue.integer(value.toLong())
    is Long -> ElementValue.integer(value)
    is UInt -> ElementValue.integer(value)
    is ByteArray -> ElementValue.bytes(value)
    is LocalDate -> ElementValue.fullDate(value)
    is LocalDateOrInstant -> ElementValue.of(value, LocalDateOrInstantSerializer)
    else -> throw IllegalArgumentException("No element value for ${value::class}")
}
