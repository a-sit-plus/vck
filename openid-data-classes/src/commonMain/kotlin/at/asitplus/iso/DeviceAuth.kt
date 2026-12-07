package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.CoseMac0
import at.asitplus.signum.indispensable.cosef.CoseSign1
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Part of the ISO/IEC 18013-5:2021 standard: Data structure for mdoc request (8.3.2.1.2.1)
 */
@Serializable
data class DeviceAuth(
    @SerialName("deviceSignature")
    @Serializable(with = CoseSign1BytesSerializer::class)
    val deviceSignature: CoseSign1<CoseHeaderLegacy, ByteArray>? = null,
    @SerialName("deviceMac")
    @Serializable(with = CoseMac0BytesSerializer::class)
    val deviceMac: CoseMac0<CoseHeaderLegacy, ByteArray>? = null,
)