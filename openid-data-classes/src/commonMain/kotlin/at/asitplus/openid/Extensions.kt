package at.asitplus.openid

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseAlgorithmSerializer
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.josef.JsonWebAlgorithm
import at.asitplus.signum.indispensable.josef.JwaSerializer
import at.asitplus.signum.indispensable.josef.JweAlgorithm
import at.asitplus.signum.indispensable.josef.JweAlgorithmSerializer
import at.asitplus.signum.indispensable.josef.JweEncryption
import at.asitplus.signum.indispensable.josef.JweEncryptionSerializer
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.JwsAlgorithmSerializer
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.JsonPrimitive
import kotlin.time.Instant

// Signum 4 has no `entries` for its algorithm identifiers, as providers add algorithms at any time: these decode an
// identifier as Signum's serializers do on the wire, so they know every algorithm of the installed providers.

/** The JWS algorithm with this `alg` identifier, or `null` if no installed provider knows it. */
internal fun String.toJwsAlgorithm(): JwsAlgorithm? =
    catchingUnwrapped { joseCompliantSerializer.decodeFromJsonElement(JwsAlgorithmSerializer, JsonPrimitive(this)) }
        .getOrNull()

/** The JWS or JWE algorithm with this `alg` identifier, or `null` if no installed provider knows it. */
internal fun String.toJsonWebAlgorithm(): JsonWebAlgorithm? =
    joseCompliantSerializer.decodeFromJsonElement(JwaSerializer, JsonPrimitive(this))
        .takeUnless { it is JsonWebAlgorithm.UNKNOWN }

/** The JWE key management algorithm with this `alg` identifier, or `null` if it is unknown. */
internal fun String.toJweAlgorithm(): JweAlgorithm? =
    joseCompliantSerializer.decodeFromJsonElement(JweAlgorithmSerializer, JsonPrimitive(this))
        .takeUnless { it is JweAlgorithm.UNKNOWN }

/** The JWE content encryption algorithm with this `enc` identifier, or `null` if it is unknown. */
internal fun String.toJweEncryption(): JweEncryption? =
    joseCompliantSerializer.decodeFromJsonElement(JweEncryptionSerializer, JsonPrimitive(this))

internal fun JwsAlgorithm.toSignatureAlgorithm(): SignatureAlgorithm? =
    (this as? JwsAlgorithm.Signature)?.algorithm

/** The COSE algorithm with this identifier, or `null` if no installed provider knows it. */
internal fun Int.toCoseAlgorithm(): CoseAlgorithm? = catchingUnwrapped {
    coseCompliantSerializer.decodeFromByteArray(
        CoseAlgorithmSerializer,
        coseCompliantSerializer.encodeToByteArray(Int.serializer(), this),
    )
}.getOrNull()

internal fun CoseAlgorithm.toSignatureAlgorithm(): SignatureAlgorithm? =
    (this as? CoseAlgorithm.Signature)?.algorithm

/** Truncate to seconds, i.e., strip milliseconds. */
fun Instant.truncateToSeconds(): Instant =
    Instant.fromEpochSeconds(this.epochSeconds)
