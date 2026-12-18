@file:OptIn(ExperimentalSerializationApi::class)

package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseContentType
import at.asitplus.signum.indispensable.cosef.CoseHeader
import at.asitplus.signum.indispensable.cosef.X5ChainSerializer
import at.asitplus.wallet.lib.cbor.CoseHeaderFactory
import at.asitplus.wallet.lib.cbor.CoseKeyReference
import at.asitplus.wallet.lib.cbor.parametersEqual
import at.asitplus.wallet.lib.cbor.parametersHashCode
import at.asitplus.wallet.lib.cbor.parametersToString
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.cbor.ByteString
import kotlinx.serialization.cbor.CborLabel

/**
 * COSE header of the messages of ISO/IEC 18013-5: the `IssuerAuth` of an mdoc, the `DeviceSignature` and `DeviceMac`
 * of a presentation, and the `ReaderAuth` of a request. It has the parameters these messages use: the algorithm, the
 * key ID, and the certificate chain (`x5chain`) of the issuer or the reader.
 */
@Serializable
data class CoseHeaderMdoc(
    @CborLabel(CoseHeader.Labels.ALGORITHM)
    @SerialName("alg")
    override val algorithm: CoseAlgorithm? = null,

    @CborLabel(CoseHeader.Labels.KEY_ID)
    @SerialName("kid")
    @ByteString
    override val keyId: ByteArray? = null,

    @CborLabel(CoseHeader.Labels.CERTIFICATE_CHAIN)
    @SerialName("x5chain")
    @Serializable(with = X5ChainSerializer::class)
    override val certificateChain: List<ByteArray>? = null,
) : CoseHeader {

    override fun equals(other: Any?): Boolean =
        this === other || (other is CoseHeaderMdoc && parametersEqual(other))

    override fun hashCode(): Int = parametersHashCode()

    override fun toString(): String = parametersToString("CoseHeaderMdoc")

    companion object : CoseHeaderFactory<CoseHeaderMdoc> {
        override val headerSerializer: KSerializer<CoseHeaderMdoc> get() = serializer()

        override fun create(algorithm: CoseAlgorithm, type: CoseContentType?, key: CoseKeyReference): CoseHeaderMdoc {
            require(type == null) { "ISO/IEC 18013-5 defines no typ for its COSE messages" }
            return CoseHeaderMdoc(algorithm = algorithm, keyId = key.keyId, certificateChain = key.certificateChain)
        }
    }
}
