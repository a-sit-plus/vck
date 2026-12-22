package at.asitplus.iso

import kotlinx.serialization.KSerializer

/**
 * Maps from [Item.elementIdentifier] (the claim name) to the [KSerializer] of its value, a catalog of the value types
 * of a namespace, e.g. to decode a value with [decodeElementValue] or to build one with [ElementValue.of]. Look up the
 * serializer and cast it to its type, e.g. `map[DRIVING_PRIVILEGES] as KSerializer<Array<DrivingPrivilege>>`.
 */
typealias ElementIdentifierToItemValueSerializerMap
        = Map<String, KSerializer<*>>

/**
 * Maps from ISO mdoc namespaces to the element identifiers (the claim names) to the [KSerializer] of their values, see
 * [ElementIdentifierToItemValueSerializerMap].
 */
typealias IsoNamespaceToElementIdentifierToItemValueSerializerMap
        = Map<String, ElementIdentifierToItemValueSerializerMap>
