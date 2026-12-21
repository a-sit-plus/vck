package at.asitplus.wallet.lib.iso

import at.asitplus.iso.ElementValue
import at.asitplus.iso.IssuerSignedItem
import at.asitplus.iso.IssuerSignedList
import at.asitplus.iso.IssuerSignedListSerializer
import at.asitplus.iso.decodeElementValue
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.eupid.EU_PID_DOCTYPE
import at.asitplus.wallet.eupid.EuPidDataElements
import at.asitplus.wallet.eupid.EuPidItemValueSerializerMap
import at.asitplus.wallet.eupid.PlaceOfBirth
import at.asitplus.wallet.mdl.DrivingPrivilege
import at.asitplus.wallet.mdl.MDL_NAMESPACE
import at.asitplus.wallet.mdl.MobileDrivingLicenceDataElements
import at.asitplus.wallet.mdl.MobileDrivingLicenceItemValueSerializerMap
import io.kotest.matchers.shouldBe
import kotlinx.datetime.LocalDate
import kotlinx.serialization.KSerializer
import kotlin.random.Random

/**
 * The serializers of [MobileDrivingLicenceItemValueSerializerMap] and [EuPidItemValueSerializerMap] build and decode the
 * element values of issued credentials, without any registration.
 */
@Suppress("UNCHECKED_CAST")
val SchemeItemValueSerializerMapTest by matrixSuite {

    /** [items] issued in an [IssuerSignedList], as a holder receives them. */
    fun issuedAndReceived(namespace: String, vararg items: IssuerSignedItem): List<IssuerSignedItem> =
        coseCompliantSerializer.decodeFromByteArray(
            IssuerSignedListSerializer(namespace),
            coseCompliantSerializer.encodeToByteArray(
                IssuerSignedListSerializer(namespace),
                IssuerSignedList.fromIssuerSignedItems(items.toList(), namespace),
            ),
        ).entries.map { it.value }

    "an mDL birth_date issued with the serializer of the map is a full-date with tag 1004" {
        val serializer = MobileDrivingLicenceItemValueSerializerMap.getValue(MDL_NAMESPACE)
            .getValue(MobileDrivingLicenceDataElements.BIRTH_DATE) as KSerializer<LocalDate>
        val item = IssuerSignedItem(
            0u, Random.nextBytes(16), MobileDrivingLicenceDataElements.BIRTH_DATE,
            ElementValue.of(LocalDate(1990, 1, 1), serializer),
        )

        val received = issuedAndReceived(MDL_NAMESPACE, item).single()

        received.elementValue shouldBe ElementValue.fullDate(LocalDate(1990, 1, 1))
        received.decodeElementValue(serializer) shouldBe LocalDate(1990, 1, 1)
    }

    "mDL driving privileges issued and decoded with the serializer of the map" {
        val serializer = MobileDrivingLicenceItemValueSerializerMap.getValue(MDL_NAMESPACE)
            .getValue(MobileDrivingLicenceDataElements.DRIVING_PRIVILEGES) as KSerializer<Array<DrivingPrivilege>>
        val privileges = arrayOf(DrivingPrivilege("B", issueDate = LocalDate(2020, 2, 3)))
        val item = IssuerSignedItem(
            0u, Random.nextBytes(16), MobileDrivingLicenceDataElements.DRIVING_PRIVILEGES,
            ElementValue.of(privileges, serializer),
        )

        val received = issuedAndReceived(MDL_NAMESPACE, item).single()

        received.decodeElementValue(serializer).toList() shouldBe privileges.toList()
    }

    "an EU PID place_of_birth decoded with the serializer of the map is the PlaceOfBirth" {
        val serializer = EuPidItemValueSerializerMap.getValue(EU_PID_DOCTYPE)
            .getValue(EuPidDataElements.PLACE_OF_BIRTH) as KSerializer<PlaceOfBirth>
        val placeOfBirth = PlaceOfBirth(country = "AT", locality = "Graz")
        val item = IssuerSignedItem(
            0u, Random.nextBytes(16), EuPidDataElements.PLACE_OF_BIRTH,
            ElementValue.of(placeOfBirth, serializer),
        )

        val received = issuedAndReceived(EU_PID_DOCTYPE, item).single()

        received.decodeElementValue(serializer) shouldBe placeOfBirth
    }
}
