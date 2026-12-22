package at.asitplus.wallet.lib.data

import at.asitplus.openid.ClaimDescription
import at.asitplus.openid.OpenId4VciClaimsPathPointer
import at.asitplus.openid.OpenId4VciClaimsPathPointerSegmentString
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.*
import at.asitplus.wallet.sdjwt.HolderKeyBinding

object ConstantIndex {

    enum class CredentialRepresentation {
        PLAIN_JWT,
        SD_JWT,
        ISO_MDOC,
    }

    object AtomicAttribute2023 : SdJwtCredentialScheme, IsoMdocCredentialScheme, VcJwtCredentialScheme {
        const val CLAIM_GIVEN_NAME = "given_name"
        const val CLAIM_FAMILY_NAME = "family_name"
        const val CLAIM_DATE_OF_BIRTH = "date_of_birth"
        const val CLAIM_PORTRAIT = "portrait"
        override val vcType: String = "AtomicAttribute2023"
        override val sdJwtType: String = "AtomicAttribute2023"
        override val isoNamespace: String = "at.a-sit.wallet.atomic-attribute-2023"
        override val isoDocType: String = "at.a-sit.wallet.atomic-attribute-2023.iso"
        override val claimDescriptions: Set<ClaimDescription>
            get() = setOf(
                ClaimDescription(OpenId4VciClaimsPathPointer(CLAIM_GIVEN_NAME)),
                ClaimDescription(OpenId4VciClaimsPathPointer(CLAIM_FAMILY_NAME)),
                ClaimDescription(OpenId4VciClaimsPathPointer(CLAIM_DATE_OF_BIRTH)),
                ClaimDescription(OpenId4VciClaimsPathPointer(CLAIM_PORTRAIT)),
            )
        override val supportedRepresentations: Collection<CredentialRepresentation>
            get() = listOf(ISO_MDOC, PLAIN_JWT, SD_JWT)
    }

}

typealias CredentialRepresentation = ConstantIndex.CredentialRepresentation

/**
 * Holds all information needed to define one type of "credential", i.e. a collection of claims about a subject.
 */
interface CredentialScheme {

    /**
     * The `type` of the credential when using [ConstantIndex.CredentialRepresentation.PLAIN_JWT].
     * Will not be used for other representations.
     * Previously this has been used as the subtype of `CredentialSubject`, but this class has been removed.
     *
     * From W3C VC Data Model:
     * The value of the `type` property MUST be one or more terms and absolute URL strings.
     * If more than one value is provided, the order does not matter.
     */
    val vcType: String?
        get() = null

    /**
     * Type used for `vct` when using [ConstantIndex.CredentialRepresentation.SD_JWT].
     *
     * From IETF Draft SD-JWT VC:
     * Its value MUST be a case-sensitive string serving as an identifier for the type of the SD-JWT VC.
     * The `vct` value MUST be a Collision-Resistant Name as defined in Section 2 of
     * [RFC7515](https://datatracker.ietf.org/doc/html/rfc7515).
     */
    val sdJwtType: String?
        get() = null

    /**
     * Namespace to use for attributes of this credential type, when using [ConstantIndex.CredentialRepresentation.ISO_MDOC].
     *
     * From ISO/IEC 18013-5:
     * There is no requirement for the `NameSpace` format. An approach to avoid collisions is to use the
     * following general format: `[Reverse Domain].[Domain Specific Extension]`.
     */
    val isoNamespace: String?
        get() = null

    /**
     * ISO DocType to use for attributes of this credential type, when using [ConstantIndex.CredentialRepresentation.ISO_MDOC].
     *
     * From ISO/IEC 18013-5:
     * There is no requirement for the `DocType` format. An approach to avoid collisions is to use the
     * following general format: `[Reverse Domain].[Domain Specific Extension]`.
     */
    val isoDocType: String?
        get() = null

    /**
     * List of claims that may be issued separately when requested in format [ConstantIndex.CredentialRepresentation.SD_JWT]
     * or [ConstantIndex.CredentialRepresentation.ISO_MDOC].
     */
    val claimDescriptions: Set<ClaimDescription>
        get() = setOf()

    /**
     * Supported representations for this credential. Note that this is usually only one representation,
     * and should be replaced with the typed implementations of the interface [CredentialScheme].
     */
    val supportedRepresentations: Collection<CredentialRepresentation>
        get() = listOf(
            PLAIN_JWT,
            SD_JWT,
            ISO_MDOC
        )

    /**
     * Whether credentials of this scheme are bound to a key of the holder, for [ConstantIndex.CredentialRepresentation.SD_JWT]
     * (a `cnf` claim) and [ConstantIndex.CredentialRepresentation.ISO_MDOC] (a `deviceKeyInfo` in the MSO). They are by
     * default, so an issuer can't leave out the key by accident.
     *
     * Credentials in [ConstantIndex.CredentialRepresentation.PLAIN_JWT] are always bound to a holder key, as VC-K
     * presents them only in a verifiable presentation signed with it.
     */
    val holderKeyBinding: HolderKeyBinding
        get() = HolderKeyBinding.REQUIRED
}

interface SdJwtCredentialScheme : CredentialScheme {

    /**
     * From IETF Draft SD-JWT VC:
     * Its value MUST be a case-sensitive string serving as an identifier for the type of the SD-JWT VC.
     * The `vct` value MUST be a Collision-Resistant Name as defined in Section 2 of
     * [RFC7515](https://datatracker.ietf.org/doc/html/rfc7515).
     */
    override val sdJwtType: String

    override val supportedRepresentations: Collection<CredentialRepresentation>
        get() = listOf(SD_JWT)
}

interface IsoMdocCredentialScheme : CredentialScheme {

    /**
     * From ISO/IEC 18013-5:
     * There is no requirement for the `DocType` format. An approach to avoid collisions is to use the
     * following general format: `[Reverse Domain].[Domain Specific Extension]`.
     */
    override val isoDocType: String

    /**
     * From ISO/IEC 18013-5:
     * There is no requirement for the `NameSpace` format. An approach to avoid collisions is to use the
     * following general format: `[Reverse Domain].[Domain Specific Extension]`.
     */
    override val isoNamespace: String

    /**
     * Whether every claim path already includes its ISO namespace. Qualified paths are preserved even when their
     * namespace differs from [isoNamespace]. Defaults to false for schemes sharing relative paths across formats.
     */
    val isoClaimPathsAreQualified: Boolean
        get() = false

    override val supportedRepresentations: Collection<CredentialRepresentation>
        get() = listOf(ISO_MDOC)
}

/**
 * The [claimDescriptions][CredentialScheme.claimDescriptions] with paths qualified by the
 * [isoNamespace][IsoMdocCredentialScheme.isoNamespace], as the claims of an ISO mdoc are: multi-format schemes (e.g.
 * [ConstantIndex.AtomicAttribute2023]) share JSON-style claim descriptions across representations, so the namespace is
 * prefixed unless the path already starts with it. When [IsoMdocCredentialScheme.isoClaimPathsAreQualified] is true,
 * every path is preserved, independently of the scheme namespace. Metadata-derived schemes use qualified paths.
 */
val IsoMdocCredentialScheme.isoQualifiedClaimDescriptions: Set<ClaimDescription>
    get() = if (isoClaimPathsAreQualified) claimDescriptions
    else claimDescriptions.map { it.qualifiedWithIsoNamespace(isoNamespace) }.toSet()

private fun ClaimDescription.qualifiedWithIsoNamespace(isoNamespace: String): ClaimDescription {
    val firstSegment = path.firstOrNull()
    val alreadyQualified = firstSegment is OpenId4VciClaimsPathPointerSegmentString && firstSegment.string == isoNamespace
    return if (alreadyQualified) this
    else copy(path = OpenId4VciClaimsPathPointer(isoNamespace) + path)
}

interface VcJwtCredentialScheme : CredentialScheme {

    /**
     * From W3C VC Data Model:
     * The value of the `type` property MUST be one or more terms and absolute URL strings.
     * If more than one value is provided, the order does not matter.
     */
    override val vcType: String

    /**
     * Whether every claim path already starts at the root of the VC, e.g. `["credentialSubject", "given_name"]` or
     * `["issuer"]`, as claims paths for W3C VCs do (OpenID4VP 1.0, B.1.2; OpenID4VCI 1.0, C). Defaults to false for
     * schemes sharing paths relative to the credential subject across formats, see [vcJwtQualifiedClaimDescriptions].
     */
    val vcJwtClaimPathsAreQualified: Boolean
        get() = false

    override val supportedRepresentations: Collection<CredentialRepresentation>
        get() = listOf(PLAIN_JWT)
}

/**
 * The [claimDescriptions][CredentialScheme.claimDescriptions] with paths starting at the root of the W3C VC, as
 * claims paths for W3C VCs do (OpenID4VP 1.0, B.1.2; OpenID4VCI 1.0, C): multi-format schemes (e.g.
 * [ConstantIndex.AtomicAttribute2023]) share JSON-style claim descriptions of the subject across representations, so
 * `credentialSubject` is prefixed unless the path already starts with it. When
 * [VcJwtCredentialScheme.vcJwtClaimPathsAreQualified] is true, every path is preserved, so it may name a claim at the
 * root of the VC, e.g. `["issuer"]`. Metadata-derived schemes use qualified paths.
 */
val VcJwtCredentialScheme.vcJwtQualifiedClaimDescriptions: Set<ClaimDescription>
    get() = if (vcJwtClaimPathsAreQualified) claimDescriptions
    else claimDescriptions.map { it.qualifiedWithCredentialSubject() }.toSet()

private fun ClaimDescription.qualifiedWithCredentialSubject(): ClaimDescription {
    val firstSegment = path.firstOrNull()
    val alreadyQualified = firstSegment is OpenId4VciClaimsPathPointerSegmentString &&
            firstSegment.string == VcDataModelConstants.CREDENTIAL_SUBJECT
    return if (alreadyQualified) this
    else copy(path = OpenId4VciClaimsPathPointer(VcDataModelConstants.CREDENTIAL_SUBJECT) + path)
}

