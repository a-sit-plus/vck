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
import kotlinx.serialization.cbor.CborLabel

/**
 * COSE header of a registration certificate of a wallet-relying party in CWT format (ETSI TS 119 475): the
 * algorithm, the type (`typ`, `rc-wrp+cwt`), and the certificate chain (`x5chain`) of the provider of registration
 * certificates, which a verifier finds in either bucket.
 */
@Serializable
data class CoseHeaderWrprc(
    @CborLabel(CoseHeader.Labels.ALGORITHM)
    @SerialName("alg")
    override val algorithm: CoseAlgorithm? = null,

    @CborLabel(CoseHeader.Labels.TYPE)
    @SerialName("typ")
    override val type: CoseContentType? = null,

    @CborLabel(CoseHeader.Labels.CERTIFICATE_CHAIN)
    @SerialName("x5chain")
    @Serializable(with = X5ChainSerializer::class)
    override val certificateChain: List<ByteArray>? = null,
) : CoseHeader {

    override fun equals(other: Any?): Boolean =
        this === other || (other is CoseHeaderWrprc && parametersEqual(other))

    override fun hashCode(): Int = parametersHashCode()

    override fun toString(): String = parametersToString("CoseHeaderWrprc")

    companion object : CoseHeaderFactory<CoseHeaderWrprc> {
        override val headerSerializer: KSerializer<CoseHeaderWrprc> get() = serializer()

        override fun create(algorithm: CoseAlgorithm, type: CoseContentType?, key: CoseKeyReference): CoseHeaderWrprc {
            require(key.keyId == null) { "A registration certificate references its key by x5chain, not by kid" }
            return CoseHeaderWrprc(algorithm = algorithm, type = type, certificateChain = key.certificateChain)
        }
    }
}
