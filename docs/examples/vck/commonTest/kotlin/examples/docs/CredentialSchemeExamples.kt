package examples.docs

import at.asitplus.iso.CborCredentialSerializer
import at.asitplus.wallet.eupid.EU_PID_DOCTYPE
import at.asitplus.wallet.eupid.EU_PID_METADATA_URL
import at.asitplus.wallet.eupid.EuPidDataElements
import at.asitplus.wallet.eupid.EuPidItemValueSerializerMap
import at.asitplus.wallet.eupid.EuPidJsonValueEncoder
import at.asitplus.wallet.eupid.EuPidMetadataDocument
import at.asitplus.wallet.eupidsdjwt.EU_PID_SD_JWT_METADATA_URL
import at.asitplus.wallet.eupidsdjwt.EuPidSdJwtMetadataDocument
import at.asitplus.wallet.lib.LibraryInitializer
import at.asitplus.wallet.lib.data.AttributeIndex
import at.asitplus.wallet.lib.data.StaticCredentialMetadataRegistry
import at.asitplus.wallet.mdl.MDL_METADATA_URL
import at.asitplus.wallet.mdl.MobileDrivingLicenceMetadataDocument
import at.asitplus.wallet.sdjwt.SdJwtTypeMetadataDocumentRegistry
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe

fun registerBundledCredentialMetadata() {
    // --8<-- [start:schemes-static-registry]
    LibraryInitializer.registerCredentialMetadataRegistry(
        StaticCredentialMetadataRegistry(
        /* (1)! */documentRegistry = SdJwtTypeMetadataDocumentRegistry(
                EuPidSdJwtMetadataDocument, EuPidMetadataDocument, MobileDrivingLicenceMetadataDocument,
            ),
        /* (2)! */documentUrls = mapOf(
                EuPidSdJwtMetadataDocument.first to EU_PID_SD_JWT_METADATA_URL,
                EuPidMetadataDocument.first to EU_PID_METADATA_URL,
                MobileDrivingLicenceMetadataDocument.first to MDL_METADATA_URL,
            ),
        )
    )
    // --8<-- [end:schemes-static-registry]
}

fun registerEuPidSerializers() {
    // --8<-- [start:schemes-serializers]
    LibraryInitializer.registerCredentialSerializers(EuPidJsonValueEncoder, EuPidItemValueSerializerMap)
    // --8<-- [end:schemes-serializers]
}

val CredentialSchemeExamples by testSuite {

    test("the bundled metadata documents resolve the EU PID as an SD-JWT VC") {
        val vct = EuPidSdJwtMetadataDocument.first.string

        registerBundledCredentialMetadata()

        AttributeIndex.resolveSdJwtAttributeType(vct).shouldNotBeNull().sdJwtType shouldBe vct
    }

    test("the serializers decode the typed data elements of the EU PID in ISO mdoc") {
        registerEuPidSerializers()

        CborCredentialSerializer.lookupSerializer(EU_PID_DOCTYPE, EuPidDataElements.BIRTH_DATE).shouldNotBeNull()
    }
}
