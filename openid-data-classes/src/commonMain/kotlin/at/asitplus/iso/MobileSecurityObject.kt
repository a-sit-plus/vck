package at.asitplus.iso

import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.RevocationListInfo
import io.github.z4kn4fein.semver.Version
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Part of the ISO/IEC 18013-5:2021 standard: Data structure for MSO (9.1.2.4)
 */
@Serializable
data class MobileSecurityObject(
    @SerialName("version")
    @Serializable(with = IsoVersionSerializer::class)
    val parsedVersion: Version,
    @SerialName("digestAlgorithm")
    @Serializable(with = IsoDigestSerializer::class)
    val digest: Digest,
    @SerialName("valueDigests")
    val valueDigests: Map<String, ValueDigestList>,
    /**
     * The key the mdoc is bound to, `null` for a non-key-bound mdoc, which supports no mdoc authentication, so that
     * nothing protects it from being cloned (ISO/IEC FDIS 18013-5:2026, 11.3.4, 11.4.2). An mDL always has one.
     */
    @SerialName("deviceKeyInfo")
    val deviceKeyInfo: DeviceKeyInfo? = null,
    @SerialName("docType")
    val docType: String,
    @SerialName("validityInfo")
    val validityInfo: ValidityInfo,
    @SerialName("status")
    @Serializable(with = RevocationListInfo.StatusSurrogateSerializer::class)
    val status: RevocationListInfo? = null,
)
