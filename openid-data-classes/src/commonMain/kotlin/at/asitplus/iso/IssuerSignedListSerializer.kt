package at.asitplus.iso

import kotlinx.serialization.KSerializer
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * Serializes [IssuerSignedList.entries] as an array of `IssuerSignedItemBytes = #6.24(bstr .cbor IssuerSignedItem)`
 * (ISO/IEC DIS 18013-5:2026, 10.3.3), see [EmbeddedByteStringWrapperSerializer].
 *
 * A decoded entry keeps the bytes of the encoded `IssuerSignedItem` as received in
 * [at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper.serialized], and an entry is written with these bytes,
 * because the digests in the MSO are calculated over exactly these `IssuerSignedItemBytes` (ISO/IEC 18013-5:2021,
 * 9.1.2.5), and CBOR allows an issuer to encode an item differently from this library, e.g. in another key order or with
 * longer encodings of its lengths and integers. Only an entry without bytes is encoded from its value. An entry without
 * tag 24 is rejected.
 *
 * In CBOR, it works under [at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer] only. In JSON, e.g. in
 * a stored credential, each entry is the encoded `IssuerSignedItem` as a byte array.
 */
object IssuerSignedListSerializer : KSerializer<IssuerSignedList> {

    /** Returns this serializer, which needs no namespace. */
    @Deprecated(
        "The serializer needs no namespace",
        ReplaceWith("IssuerSignedListSerializer"),
        level = DeprecationLevel.WARNING,
    )
    @Suppress("UNUSED_PARAMETER")
    operator fun invoke(namespace: String): IssuerSignedListSerializer = this

    private val delegate = ListSerializer(EmbeddedByteStringWrapperSerializer(IssuerSignedItem.serializer()))

    override val descriptor: SerialDescriptor = SerialDescriptor("at.asitplus.iso.IssuerSignedList", delegate.descriptor)

    override fun serialize(encoder: Encoder, value: IssuerSignedList) =
        encoder.encodeSerializableValue(delegate, value.entries)

    override fun deserialize(decoder: Decoder): IssuerSignedList =
        IssuerSignedList(decoder.decodeSerializableValue(delegate))
}
