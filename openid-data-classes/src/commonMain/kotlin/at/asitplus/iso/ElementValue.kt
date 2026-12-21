package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import kotlinx.datetime.LocalDate
import kotlinx.serialization.SerializationStrategy
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.builtins.serializer
import kotlin.jvm.JvmStatic
import kotlin.time.Instant

/**
 * Builds the value of an ISO mdoc data element ([Item.elementValue], `DataElementValue = any`, ISO/IEC DIS
 * 18013-5:2026, 10.3.3) in the encodings ISO/IEC DIS 18013-5:2026, 13.4.2 prescribes, e.g. to issue an
 * [IssuerSignedItem]:
 * ```
 * IssuerSignedItem(digestId, random, "birth_date", ElementValue.fullDate(LocalDate(1990, 1, 1)))
 * ```
 */
object ElementValue {

    /**
     * [value] encoded with [serializer] by [coseCompliantSerializer], e.g. a value of a scheme-specific type:
     * `ElementValue.of(privileges, ArraySerializer(DrivingPrivilege.serializer()))`.
     */
    @JvmStatic
    fun <T> of(value: T, serializer: SerializationStrategy<T>): CborRaw =
        CborRaw.deserialize(coseCompliantSerializer.encodeToByteArray(serializer, value))

    /** A text string, "tstr". */
    @JvmStatic
    fun text(value: String): CborRaw = of(value, String.serializer())

    /** An integer, "int". */
    @JvmStatic
    fun integer(value: Long): CborRaw = of(value, Long.serializer())

    /** An unsigned integer, "uint". */
    fun integer(value: UInt): CborRaw = of(value, UInt.serializer())

    /** A byte string, "bstr". */
    @JvmStatic
    fun bytes(value: ByteArray): CborRaw = of(value, ByteArraySerializer())

    /** A boolean, "bool". */
    @JvmStatic
    fun bool(value: Boolean): CborRaw = of(value, Boolean.serializer())

    /** A "full-date = #6.1004(tstr)" (ISO/IEC DIS 18013-5:2026, 13.4.2; RFC 8943), see [FullDateSerializer]. */
    @JvmStatic
    fun fullDate(value: LocalDate): CborRaw = of(value, FullDateSerializer)

    /**
     * A "tdate", a date-time text string with tag 0 (RFC 8949, 3.4.1), see ISO/IEC DIS 18013-5:2026, 13.4.2 for its
     * form, and [DateTimeSerializer]. Pass an instant in whole seconds, as ISO/IEC 18013-5 does not allow fractional
     * seconds.
     */
    @JvmStatic
    fun dateTime(value: Instant): CborRaw = of(value, DateTimeSerializer)
}
