package at.asitplus.wallet.lib.openid

import at.asitplus.iso.IssuerSignedItem
import at.asitplus.iso.IssuerSignedItemSerializer
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.mdl.MDL_NAMESPACE
import at.asitplus.wallet.mdl.MobileDrivingLicenceDataElements.PORTRAIT_CAPTURE_DATE
import io.kotest.matchers.shouldBe
import kotlinx.datetime.LocalDate
import kotlin.random.Random
import kotlin.time.Instant

/** `portrait_capture_date` is a `tdate` (ISO/IEC 18013-5:2021, 7.2.1), i.e. a text string with tag 0. */
val MobileDrivingLicencePortraitCaptureDateTest by matrixSuite {

    val serializer = IssuerSignedItemSerializer(MDL_NAMESPACE, PORTRAIT_CAPTURE_DATE)

    fun item(value: Any) = IssuerSignedItem(
        digestId = 1u,
        random = Random.nextBytes(16),
        elementIdentifier = PORTRAIT_CAPTURE_DATE,
        elementValue = value,
    )

    "is decoded as an instant" {
        val item = item(Instant.parse("2024-05-06T07:08:09Z"))

        val decoded = coseCompliantSerializer.decodeFromByteArray(
            serializer, coseCompliantSerializer.encodeToByteArray(serializer, item)
        )

        decoded shouldBe item
    }

    "is decoded as a date from credentials issued with a full-date" {
        val item = item(LocalDate.parse("2024-05-06"))

        val decoded = coseCompliantSerializer.decodeFromByteArray(
            serializer, coseCompliantSerializer.encodeToByteArray(serializer, item)
        )

        decoded shouldBe item
    }
}
