package at.asitplus.wallet.lib.agent.validation.relyingParty.accessCertificate

import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.pki.Certificate
import kotlinx.serialization.Serializable


private val OID_ORGANIZATION_IDENTIFIER = ObjectIdentifier("2.5.4.97")
private val OID_SERIAL_NUMBER = ObjectIdentifier("2.5.4.5")

/**
 * Helper interface for the access certificate identifier
 */
@Serializable
sealed interface WrpacIdentifier {
    val identifier: String

    @Serializable
    data class WrpacNaturalIdentifier(override val identifier: String) : WrpacIdentifier

    @Serializable
    data class WrpacLegalIdentifier(override val identifier: String) : WrpacIdentifier
}

/**
 * Extension function to extract access certificate identifier
 * See: ETSI TS 119 475 V1.2.1 - 5.1.2 and 5.1.4
 */
fun Certificate.getWrpIdentifier() = catchingUnwrapped {
    subjectAttributeContent(OID_ORGANIZATION_IDENTIFIER)?.let {
        return@catchingUnwrapped WrpacIdentifier.WrpacLegalIdentifier(it)
    }

    subjectAttributeContent(OID_SERIAL_NUMBER)?.let {
        return@catchingUnwrapped WrpacIdentifier.WrpacNaturalIdentifier(it)
    }

    throw Throwable("Unable to extract access certificate identifier")
}

/**
 * The content of the first attribute with [oid] in the subject name, decoded as UTF-8 from its encoded value whatever
 * its string type, or `null` if there is none or its value is not primitive.
 */
private fun Certificate.subjectAttributeContent(oid: ObjectIdentifier): String? =
    tbsCertificate.subjectName.relativeDistinguishedNames
        .flatMap { it.attrsAndValues }
        .firstOrNull { it.oid == oid }
        ?.let { (it.asn1.toRepresentation().value as? Asn1Primitive)?.content?.decodeToString() }
