@file:OptIn(ExperimentalSerializationApi::class)

package at.asitplus.wallet.lib.cbor

import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseContentType
import at.asitplus.signum.indispensable.cosef.CoseHeader
import at.asitplus.signum.indispensable.cosef.X5ChainSerializer
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.cbor.ByteString
import kotlinx.serialization.cbor.CborLabel

/**
 * COSE header of a status list token in CWT format, see Token Status List, Section 5.2: the algorithm, the type
 * (`typ`, `application/statuslist+cwt`), and the key of the status issuer by its key ID, its certificate chain
 * (`x5chain`), or both.
 */
@Serializable
data class CoseHeaderStatusList(
    @CborLabel(CoseHeader.Labels.ALGORITHM)
    @SerialName("alg")
    override val algorithm: CoseAlgorithm? = null,

    @CborLabel(CoseHeader.Labels.KEY_ID)
    @SerialName("kid")
    @ByteString
    override val keyId: ByteArray? = null,

    @CborLabel(CoseHeader.Labels.TYPE)
    @SerialName("typ")
    override val type: CoseContentType? = null,

    @CborLabel(CoseHeader.Labels.CERTIFICATE_CHAIN)
    @SerialName("x5chain")
    @Serializable(with = X5ChainSerializer::class)
    override val certificateChain: List<ByteArray>? = null,
) : CoseHeader {

    override fun equals(other: Any?): Boolean =
        this === other || (other is CoseHeaderStatusList && parametersEqual(other))

    override fun hashCode(): Int = parametersHashCode()

    override fun toString(): String = parametersToString("CoseHeaderStatusList")

    companion object : CoseHeaderFactory<CoseHeaderStatusList> {
        override val headerSerializer: KSerializer<CoseHeaderStatusList> get() = serializer()

        override fun create(algorithm: CoseAlgorithm, type: CoseContentType?, key: CoseKeyReference) =
            CoseHeaderStatusList(
                algorithm = algorithm,
                keyId = key.keyId,
                type = type,
                certificateChain = key.certificateChain,
            )
    }
}
