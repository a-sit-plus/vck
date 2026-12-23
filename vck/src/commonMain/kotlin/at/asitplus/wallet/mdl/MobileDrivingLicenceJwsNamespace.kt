package at.asitplus.wallet.mdl

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * JWS representation of a [MobileDrivingLicence].
 */
@Deprecated("ISO/IEC FDIS 18013-5:2026 removed server retrieval, use device retrieval, see MobileDrivingLicence")
@Serializable
data class MobileDrivingLicenceJwsNamespace(
    @SerialName(MDL_NAMESPACE)
    val mdl: MobileDrivingLicence,
)