package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray

private const val NAMESPACE = "org.example.1"
private const val OTHER_NAMESPACE = "org.example.2"
private const val ELEMENT = "approval"
private const val OTHER_ELEMENT = "other"

/** Authorization of the data elements the device key signs or MACs (ISO/IEC FDIS 18013-5:2026, 11.3.4). */
val KeyAuthorizationTest by matrixSuite {

    "a name space is authorized with all its data elements" {
        val authorization = KeyAuthorization(namespaces = arrayOf(NAMESPACE))

        val authorized = listOf(NAMESPACE to ELEMENT, NAMESPACE to OTHER_ELEMENT, OTHER_NAMESPACE to ELEMENT)
            .map { (namespace, element) -> authorization.isAuthorized(namespace, element) }

        authorized shouldBe listOf(true, true, false)
    }

    "a data element is authorized in its name space only" {
        val authorization = KeyAuthorization(dataElements = mapOf(NAMESPACE to arrayOf(ELEMENT)))

        val authorized = listOf(NAMESPACE to ELEMENT, NAMESPACE to OTHER_ELEMENT, OTHER_NAMESPACE to ELEMENT)
            .map { (namespace, element) -> authorization.isAuthorized(namespace, element) }

        authorized shouldBe listOf(true, false, false)
    }

    "decoding results in an equal object" {
        val authorization = KeyAuthorization(
            namespaces = arrayOf(OTHER_NAMESPACE),
            dataElements = mapOf(NAMESPACE to arrayOf(ELEMENT, OTHER_ELEMENT)),
        )

        val decoded = coseCompliantSerializer.decodeFromByteArray<KeyAuthorization>(
            coseCompliantSerializer.encodeToByteArray(authorization)
        )

        decoded shouldBe authorization
        decoded.hashCode() shouldBe authorization.hashCode()
    }
}
