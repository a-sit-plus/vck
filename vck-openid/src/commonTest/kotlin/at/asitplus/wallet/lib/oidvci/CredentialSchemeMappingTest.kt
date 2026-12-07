package at.asitplus.wallet.lib.oidvci

import at.asitplus.openid.ClaimDescription
import at.asitplus.openid.CredentialFormatEnum
import at.asitplus.openid.OpenIdConstants.BINDING_METHOD_COSE_KEY
import at.asitplus.openid.OpenIdConstants.BINDING_METHOD_DID_KEY
import at.asitplus.openid.OpenIdConstants.BINDING_METHOD_JWK
import at.asitplus.openid.OpenId4VciClaimsPathPointer
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.*
import at.asitplus.wallet.lib.data.ExtractedIsoMdocCredentialScheme
import at.asitplus.wallet.lib.data.ExtractedVcJwtCredentialScheme
import at.asitplus.wallet.lib.data.VcDataModelConstants
import at.asitplus.wallet.lib.data.toCredentialScheme
import at.asitplus.wallet.sdjwt.SdJwtTypeMetadataDefinition
import at.asitplus.wallet.sdjwt.SdJwtTypeMetadataClaimInformation
import at.asitplus.wallet.sdjwt.SdJwtTypeMetadataClaimInformationList
import at.asitplus.wallet.sdjwt.SdJwtTypeMetadataClaimInformationPath
import at.asitplus.wallet.sdjwt.SdJwtTypeMetadataClaimInformationPathSegmentName
import at.asitplus.wallet.sdjwt.SdJwtTypeMetadataVckExtensions
import at.asitplus.wallet.sdjwt.SdJwtVcType
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.collections.shouldNotContain
import io.kotest.matchers.maps.shouldContainKey
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf

val CredentialSchemeMappingTest by matrixSuite {

    val mapper = DefaultCredentialSchemeMapper()

    test("AtomicAttribute in plain JWT") {
        val expectedKey = "${AtomicAttribute2023.vcType}#${CredentialFormatEnum.JWT_VC.text}"
        mapper.toCredentialIdentifier(AtomicAttribute2023, PLAIN_JWT) shouldBe expectedKey
        mapper.map(AtomicAttribute2023).shouldContainKey(expectedKey)
        mapper.decodeFromCredentialIdentifier(expectedKey) shouldBe Pair(AtomicAttribute2023, PLAIN_JWT)
    }

    test("AtomicAttribute in SD-JWT") {
        val expectedKey = "${AtomicAttribute2023.sdJwtType}#${CredentialFormatEnum.DC_SD_JWT.text}"
        mapper.toCredentialIdentifier(AtomicAttribute2023, SD_JWT) shouldBe expectedKey
        mapper.map(AtomicAttribute2023).shouldContainKey(expectedKey)
        mapper.decodeFromCredentialIdentifier(expectedKey) shouldBe Pair(AtomicAttribute2023, SD_JWT)
    }

    test("AtomicAttribute in ISO mDoc") {
        val expectedKey = AtomicAttribute2023.isoDocType
        mapper.toCredentialIdentifier(AtomicAttribute2023, ISO_MDOC) shouldBe expectedKey
        mapper.map(AtomicAttribute2023).shouldContainKey(expectedKey)
        mapper.decodeFromCredentialIdentifier(expectedKey) shouldBe Pair(AtomicAttribute2023, ISO_MDOC)
    }

    test("binding methods are the ones of OpenID4VCI 1.0, 12.2.4 for each format") {
        val formats = mapper.map(AtomicAttribute2023)
        formats[mapper.toCredentialIdentifier(AtomicAttribute2023, ISO_MDOC)].shouldNotBeNull()
            .supportedBindingMethods shouldBe setOf(BINDING_METHOD_COSE_KEY)
        formats[mapper.toCredentialIdentifier(AtomicAttribute2023, SD_JWT)].shouldNotBeNull()
            .supportedBindingMethods shouldBe setOf(BINDING_METHOD_JWK)
        formats[mapper.toCredentialIdentifier(AtomicAttribute2023, PLAIN_JWT)].shouldNotBeNull()
            .supportedBindingMethods shouldBe setOf(BINDING_METHOD_DID_KEY)
    }

    test("AtomicAttribute ISO claims are namespace-qualified") {
        val format = mapper.map(AtomicAttribute2023)[AtomicAttribute2023.isoDocType].shouldNotBeNull()
        val paths = format.credentialMetadata?.claimDescription.shouldNotBeNull().map { it.path }
        paths shouldContain
                OpenId4VciClaimsPathPointer(AtomicAttribute2023.isoNamespace, AtomicAttribute2023.CLAIM_GIVEN_NAME)
        // The un-qualified JSON-style path must not be advertised for the ISO mdoc representation.
        paths shouldNotContain OpenId4VciClaimsPathPointer(AtomicAttribute2023.CLAIM_GIVEN_NAME)
    }

    test("AtomicAttribute plain JWT claims point into the VC, OpenID4VCI 1.0, C") {
        val format = mapper.map(AtomicAttribute2023)[mapper.toCredentialIdentifier(AtomicAttribute2023, PLAIN_JWT)]
            .shouldNotBeNull()
        val paths = format.credentialMetadata?.claimDescription.shouldNotBeNull().map { it.path }
        paths shouldContain OpenId4VciClaimsPathPointer(
            VcDataModelConstants.CREDENTIAL_SUBJECT,
            AtomicAttribute2023.CLAIM_GIVEN_NAME,
        )
        paths shouldNotContain OpenId4VciClaimsPathPointer(AtomicAttribute2023.CLAIM_GIVEN_NAME)
    }

    test("plain JWT claims already starting with credentialSubject are not double-prefixed") {
        val path = OpenId4VciClaimsPathPointer(VcDataModelConstants.CREDENTIAL_SUBJECT, "given_name")
        val scheme = ExtractedVcJwtCredentialScheme(
            vcType = "IDCredential",
            claimDescriptions = setOf(ClaimDescription(path)),
        )
        val format = scheme.toPlainJwtSupportedCredentialFormat("identifier").second

        format.credentialMetadata?.claimDescription.shouldNotBeNull().map { it.path } shouldBe listOf(path)
    }

    test("plain JWT claims at the root of the VC are advertised unchanged if the paths are qualified") {
        val path = OpenId4VciClaimsPathPointer("issuer")
        val scheme = ExtractedVcJwtCredentialScheme(
            vcType = "IDCredential",
            claimDescriptions = setOf(ClaimDescription(path)),
            vcJwtClaimPathsAreQualified = true,
        )

        val format = scheme.toPlainJwtSupportedCredentialFormat("identifier").second

        format.credentialMetadata?.claimDescription.shouldNotBeNull().map { it.path } shouldBe listOf(path)
    }

    test("plain JWT metadata paths are advertised without adding credentialSubject") {
        val scheme = SdJwtTypeMetadataDefinition(
            vct = SdJwtVcType("urn:test:vc-jwt-metadata"),
            vckExtensions = SdJwtTypeMetadataVckExtensions(
                format = at.asitplus.wallet.sdjwt.CredentialFormatEnum.JWT_VC,
                vcType = "IDCredential",
            ),
            claims = SdJwtTypeMetadataClaimInformationList(listOf(
                SdJwtTypeMetadataClaimInformation(
                    path = SdJwtTypeMetadataClaimInformationPath(listOf(
                        SdJwtTypeMetadataClaimInformationPathSegmentName("issuer"),
                    )),
                    isMandatory = true,
                )
            )),
        ).toSdJwtTypeMetadata().toCredentialScheme()

        val format = scheme.shouldBeInstanceOf<ExtractedVcJwtCredentialScheme>()
            .toPlainJwtSupportedCredentialFormat("identifier").second

        format.credentialMetadata?.claimDescription.shouldNotBeNull().map { it.path } shouldBe
                listOf(OpenId4VciClaimsPathPointer("issuer"))
    }

    test("already namespace-qualified ISO claims are not double-prefixed") {
        val namespace = "org.iso.18013.5.1"
        val scheme = ExtractedIsoMdocCredentialScheme(
            isoDocType = "org.iso.18013.5.1.mDL",
            isoNamespace = namespace,
            claimDescriptions = setOf(ClaimDescription(OpenId4VciClaimsPathPointer(namespace, "given_name"))),
        )
        val (_, format) = scheme.toIsoMdocSupportedCredentialFormat("identifier")
        format.credentialMetadata?.claimDescription.shouldNotBeNull().map { it.path } shouldBe
                listOf(OpenId4VciClaimsPathPointer(namespace, "given_name"))
    }

    test("code-defined schemes can explicitly preserve paths from different namespaces") {
        val path = OpenId4VciClaimsPathPointer("org.iso.18013.5.1.aamva", "element")
        val scheme = ExtractedIsoMdocCredentialScheme(
            isoDocType = "org.iso.18013.5.1.mDL",
            isoNamespace = "org.iso.18013.5.1",
            claimDescriptions = setOf(ClaimDescription(path)),
            isoClaimPathsAreQualified = true,
        )
        val (_, format) = scheme.toIsoMdocSupportedCredentialFormat("identifier")

        format.credentialMetadata?.claimDescription.shouldNotBeNull().map { it.path } shouldBe listOf(path)
    }

    "ISO metadata paths are advertised without adding a namespace" - {
        listOf(
            "org.iso.18013.5.1" to "org.iso.18013.5.1",
            "org.iso.18013.5.1" to "org.iso.18013.5.1.aamva",
            null to "org.iso.18013.5.1.aamva",
        ).asData(nameFn = { "scheme namespace=${it.first}, path namespace=${it.second}" }) - { (namespace, pathNamespace) ->
            "preserves the qualified metadata path" {
                val metadata = SdJwtTypeMetadataDefinition(
                    vct = SdJwtVcType("org.iso.18013.5.1.mDL"),
                    vckExtensions = SdJwtTypeMetadataVckExtensions(
                        format = at.asitplus.wallet.sdjwt.CredentialFormatEnum.MSO_MDOC,
                        isoDocType = "org.iso.18013.5.1.mDL",
                        isoNamespace = namespace,
                    ),
                    claims = SdJwtTypeMetadataClaimInformationList(listOf(
                        SdJwtTypeMetadataClaimInformation(
                            path = SdJwtTypeMetadataClaimInformationPath(listOf(
                                SdJwtTypeMetadataClaimInformationPathSegmentName(pathNamespace),
                                SdJwtTypeMetadataClaimInformationPathSegmentName("family_name"),
                            )),
                            isMandatory = true,
                        )
                    )),
                ).toSdJwtTypeMetadata()
                val scheme = metadata.toCredentialScheme()
                val format = mapper.map(scheme)["org.iso.18013.5.1.mDL"].shouldNotBeNull()

                format.credentialMetadata?.claimDescription.shouldNotBeNull().map { it.path } shouldBe
                        listOf(OpenId4VciClaimsPathPointer(pathNamespace, "family_name"))
            }
        }
    }

    test("unknown scheme in plain JWT") {
        val key = "${randomString()}#${CredentialFormatEnum.JWT_VC.text}"
        mapper.decodeFromCredentialIdentifier(key).shouldBeNull()
    }

    test("unknown scheme in SD-JWT") {
        val key = "${randomString()}#${CredentialFormatEnum.DC_SD_JWT.text}"
        mapper.decodeFromCredentialIdentifier(key).shouldBeNull()
    }

    test("unknown scheme in ISO mDoc") {
        val key = "${randomString()}#${CredentialFormatEnum.MSO_MDOC.text}"
        mapper.decodeFromCredentialIdentifier(key).shouldBeNull()
    }

    test("unknown scheme, no format") {
        mapper.decodeFromCredentialIdentifier(randomString()).shouldBeNull()
    }
}
