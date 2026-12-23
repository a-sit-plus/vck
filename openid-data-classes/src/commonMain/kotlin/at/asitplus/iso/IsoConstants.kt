package at.asitplus.iso

import io.github.z4kn4fein.semver.Version
import kotlin.jvm.JvmField

/** Constants of ISO/IEC FDIS 18013-5:2026. */
object IsoConstants {
    /**
     * Version 1.0 of a versioned structure, e.g. of a [DeviceRequest] with none of the elements that require
     * [VERSION_1_1].
     */
    @JvmField
    val VERSION_1_0 = Version(1, 0)

    /**
     * Version 1.1 of a versioned structure, e.g. of a [DeviceRequest]: "When deviceRequestInfo, readerAuthAll, or any
     * of the DocRequestInfo elements defined in this document are present in the request, the version shall be "1.1""
     * (ISO/IEC FDIS 18013-5:2026, 9.2.2).
     */
    @JvmField
    val VERSION_1_1 = Version(1, 1)
}
