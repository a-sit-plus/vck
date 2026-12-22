@file:Suppress("unused")

package at.asitplus.wallet.lib

import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.cosef.mldsa.installCosefMlDsa
import at.asitplus.signum.indispensable.josef.mldsa.installJosefMlDsa
import at.asitplus.signum.indispensable.pki.installPkix
import at.asitplus.signum.supreme.installSupremeMlDsa
import at.asitplus.wallet.lib.data.AttributeIndex
import at.asitplus.wallet.lib.data.CredentialMetadataRegistry
import at.asitplus.wallet.lib.data.CredentialScheme
import kotlinx.serialization.json.JsonElement

/**
 * Called by other libraries to register credential schemes with this library.
 */
object LibraryInitializer {

    /**
     * Installs every [Signum] provider VC-K needs: _Supreme_ for the cryptographic operations,
     * _Indispensable PKIX_ for typed X.509 extensions, names and attributes, and _Indispensable Josef_ and
     * _Indispensable Cosef_ for the JOSE and COSE algorithms and key formats, each with ML-DSA (ML-DSA-65 and
     * ML-DSA-87, RFC 9964), e.g. for holder keys. Holder keys with ML-DSA are standardized for SD-JWT VCs only: ISO/IEC
     * 18013-5 approves no ML-DSA algorithm for mdoc device signatures, and the `did:key` multicodecs of ML-DSA keys,
     * which bind a VC-JWT, are a draft.
     *
     * Call this once at application startup, before the first Signum operation and **before decoding stored
     * credentials**: a key decoded before its provider is installed keeps an unknown algorithm for good, and
     * without _Indispensable PKIX_, X.509 extensions, subject alternative names and attributes stay generic values,
     * which changes client identifier and trust decisions.
     *
     * Calling it more than once does no harm.
     */
    fun installSignum() {
        Signum.installSupremeMlDsa()
        Signum.installPkix()
        Signum.installJosefMlDsa()
        Signum.installCosefMlDsa()
    }

    fun registerCredentialMetadataRegistry(
        credentialMetadataRegistry: CredentialMetadataRegistry
    ) {
        AttributeIndex.registerCredentialMetadataRegistry(credentialMetadataRegistry)
    }

    /**
     * Register [credentialScheme] to be used with this library, e.g. in OpenID protocol implementations.
     */
    fun registerExtensionLibrary(
        credentialScheme: CredentialScheme,
    ) {
        AttributeIndex.registerAttributeType(credentialScheme)
    }

    /**
     * Has no effect: VC-K no longer uses registered serializers or encoders.
     *
     * The data element values of ISO mdocs are `CborRaw`, exactly as encoded: decode one with
     * `item.decodeElementValue(serializer)`, e.g. with a serializer of `EuPidItemValueSerializerMap`, and build one
     * with `ElementValue`. DCQL and `CredentialToJsonConverter` convert them to JSON from their CBOR item
     * (RFC 8949, 6.1). Pass a claim of an SD-JWT VC with a custom type with `ClaimToBeIssued.of(name, value,
     * serializer)`.
     */
    @Deprecated(
        "Has no effect: VC-K no longer uses registered serializers or encoders. Decode ISO element values with " +
                "decodeElementValue, build them with ElementValue, and pass SD-JWT claims of custom types with " +
                "ClaimToBeIssued.of. Removed in 12.0",
        level = DeprecationLevel.WARNING,
    )
    @Suppress("UNUSED_PARAMETER", "DEPRECATION")
    fun registerCredentialSerializers(
        jsonValueEncoder: JsonValueEncoder,
        itemValueSerializerMap: IsoNamespaceToElementIdentifierToItemValueSerializerMap = mapOf(),
    ) {
    }

}

/**
 * Used to encode any value into a [JsonElement]. VC-K no longer uses it.
 */
@Deprecated(
    "VC-K no longer uses registered JSON encoders: pass SD-JWT claims of custom types with " +
            "ClaimToBeIssued.of(name, value, serializer). Removed in 12.0",
    level = DeprecationLevel.WARNING,
)
typealias JsonValueEncoder
        = (value: Any) -> JsonElement?

@Deprecated(
    "Moved to at.asitplus.iso",
    ReplaceWith("ElementIdentifierToItemValueSerializerMap", "at.asitplus.iso.ElementIdentifierToItemValueSerializerMap"),
    level = DeprecationLevel.WARNING,
)
typealias ElementIdentifierToItemValueSerializerMap = at.asitplus.iso.ElementIdentifierToItemValueSerializerMap

@Deprecated(
    "Moved to at.asitplus.iso",
    ReplaceWith(
        "IsoNamespaceToElementIdentifierToItemValueSerializerMap",
        "at.asitplus.iso.IsoNamespaceToElementIdentifierToItemValueSerializerMap"
    ),
    level = DeprecationLevel.WARNING,
)
typealias IsoNamespaceToElementIdentifierToItemValueSerializerMap =
        at.asitplus.iso.IsoNamespaceToElementIdentifierToItemValueSerializerMap
