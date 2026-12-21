// DRAFT, not compiled yet: see docs/examples-draft/README.md
package examples.docs

fun registerCredentialSchemes() {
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

    // --8<-- [start:schemes-remote-registry]
    val base = "https://raw.githubusercontent.com/a-sit-plus/credentials-collection/main"

    LibraryInitializer.registerCredentialMetadataRegistry(
        RemoteCredentialMetadataRegistry(
            httpClient = httpClient,
            clock = Clock.System,
        /* (1)! */documentUrls = mutableMapOf(
                SdJwtVcType("urn:eudi:ehic:1") to "$base/ehic.json",
                SdJwtVcType("eu.europa.ec.av.1") to "$base/age-verification.json",
            ),
        /* (2)! */aliases = mapOf(
                CredentialMetadataLookup(ISO_MDOC, "eu.europa.ec.av.1") to SdJwtVcType("eu.europa.ec.av.1"),
            ),
        )
    )
    // --8<-- [end:schemes-remote-registry]

    // --8<-- [start:schemes-serializers]
    LibraryInitializer.registerCredentialSerializers(EuPidJsonValueEncoder, EuPidItemValueSerializerMap)
    // --8<-- [end:schemes-serializers]
}
