package at.asitplus.wallet.lib.openid

import at.asitplus.iso.ElementValue
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.wallet.lib.data.LocalDateOrInstant
import at.asitplus.wallet.lib.data.LocalDateOrInstantSerializer
import at.asitplus.wallet.mdl.DrivingPrivilege
import kotlinx.datetime.LocalDate
import kotlinx.serialization.builtins.ArraySerializer

/**
 * The ISO mdoc data element value of a claim value of a test, for the types the tests issue. Throws for other types,
 * as VC-K has no generic encoding of `Any`.
 */
internal fun testElementValue(value: Any): CborRaw = when (value) {
    is String -> ElementValue.text(value)
    is Boolean -> ElementValue.bool(value)
    is ByteArray -> ElementValue.bytes(value)
    is LocalDate -> ElementValue.fullDate(value)
    is LocalDateOrInstant -> ElementValue.of(value, LocalDateOrInstantSerializer)
    is Array<*> if value.all { it is DrivingPrivilege } -> ElementValue.of(
        value.filterIsInstance<DrivingPrivilege>().toTypedArray(),
        ArraySerializer(DrivingPrivilege.serializer())
    )

    else -> throw IllegalArgumentException("No element value for ${value::class}")
}
