@file:Suppress("unused")

package at.asitplus.wallet.lib

import at.asitplus.iso.CborCredentialSerializer
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.cosef.mldsa.installCosefMlDsa
import at.asitplus.signum.indispensable.josef.mldsa.installJosefMlDsa
import at.asitplus.signum.indispensable.pki.installPkix
import at.asitplus.signum.supreme.installSupremeMlDsa
import at.asitplus.wallet.lib.data.AttributeIndex
import at.asitplus.wallet.lib.data.CredentialMetadataRegistry
import at.asitplus.wallet.lib.data.CredentialScheme
import at.asitplus.wallet.lib.data.JsonCredentialSerializer
import kotlinx.serialization.KSerializer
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
     * Register encoders for certain types used in ISO mDoc credential schemes,
     * to help encoding "any" values in [at.asitplus.iso.IssuerSignedItem].
     * See the function typealiases in [JsonValueEncoder] and [ElementIdentifierToItemValueSerializerMap]
     * for implementation notes.
     * Example for [jsonValueEncoder]:
     * ```
     * when (it) {
     *     is DrivingPrivilege -> joseCompliantSerializer.encodeToJsonElement(it)
     *     is LocalDate -> joseCompliantSerializer.encodeToJsonElement(it)
     *     is UInt -> joseCompliantSerializer.encodeToJsonElement(it)
     *     else -> null
     * }
     * ```
     *
     * Example for [itemValueSerializerMap]:
     * ```
     * mapOf(
     *     "org.iso.18013.5.1" to mapOf(
     *         MobileDrivingLicenceDataElements.BIRTH_DATE to LocalDate.serializer(),
     *         MobileDrivingLicenceDataElements.PORTRAIT to ByteArraySerializer(),
     *     )
     * )
     * ```
     *
     * @param jsonValueEncoder used to describe the credential in input descriptors (Presentation Exchange)
     * @param itemValueSerializerMap used to actually serialize and deserialize `Any` object in
     * [at.asitplus.iso.IssuerSignedItemSerializer], with `elementIdentifier` and `namespace` as the keys
     */
    fun registerCredentialSerializers(
        jsonValueEncoder: JsonValueEncoder,
        itemValueSerializerMap: IsoNamespaceToElementIdentifierToItemValueSerializerMap = mapOf(),
    ) {
        JsonCredentialSerializer.register(jsonValueEncoder)
        itemValueSerializerMap.forEach {
            CborCredentialSerializer.register(it.value, it.key)
        }
    }

}

/**
 * Used to encode any value into a [JsonElement], implementation may be
 * ```
 * when (it) {
 *     is DrivingPrivilege -> joseCompliantSerializer.encodeToJsonElement(it)
 *     else -> null
 * }
 * ```
 * Credential libraries need to implement only for custom types, as platform types are covered by this library.
 */
typealias JsonValueEncoder
        = (value: Any) -> JsonElement?

/**
 * Maps from [at.asitplus.iso.IssuerSignedItem.elementIdentifier] (the claim name) to its corresponding
 * [KSerializer].
 */
typealias ElementIdentifierToItemValueSerializerMap
        = Map<String, KSerializer<*>>

/**
 * Maps from ISO mDoc namespaces to the element identifier (the claim name) to its corresponding
 * [KSerializer].
 */
typealias IsoNamespaceToElementIdentifierToItemValueSerializerMap
        = Map<String, ElementIdentifierToItemValueSerializerMap>
