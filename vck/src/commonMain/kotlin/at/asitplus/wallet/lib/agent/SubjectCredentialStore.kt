package at.asitplus.wallet.lib.agent

import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import at.asitplus.wallet.lib.jws.JwsHeaderSdJwtVc
import at.asitplus.wallet.lib.jws.decodeProtectedHeader
import at.asitplus.wallet.lib.jws.parseCertificateChain
import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.csc.api.serializers.Base64X509CertificateSerializer
import at.asitplus.iso.CoseHeaderMdoc
import at.asitplus.iso.IssuerSigned
import at.asitplus.iso.sha256
import at.asitplus.openid.CredentialFormatEnum
import at.asitplus.openid.IssuerMetadata
import at.asitplus.openid.OAuth2AuthorizationServerMetadata
import at.asitplus.openid.SupportedCredentialFormat
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.leaf
import at.asitplus.wallet.lib.cbor.CoseHeaderLabels
import at.asitplus.wallet.lib.data.AttributeIndex
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.*
import at.asitplus.wallet.lib.data.CredentialScheme
import at.asitplus.wallet.lib.data.IsoMdocCredentialScheme
import at.asitplus.wallet.lib.data.SdJwtCredentialScheme
import at.asitplus.wallet.lib.data.SelectiveDisclosureItem
import at.asitplus.wallet.lib.data.VcDataModelConstants.VERIFIABLE_CREDENTIAL
import at.asitplus.wallet.lib.data.VcJwtCredentialScheme
import at.asitplus.wallet.lib.data.VerifiableCredentialJws
import at.asitplus.wallet.lib.data.VerifiableCredentialSdJwt
import at.asitplus.wallet.lib.jws.SdJwtSigned
import at.asitplus.wallet.lib.validation.CredentialValidationResult
import at.asitplus.wallet.lib.validation.ValidatedCredential
import io.ktor.utils.io.core.toByteArray
import io.matthewnelson.encoding.base64.Base64
import io.matthewnelson.encoding.core.Decoder.Companion.decodeToByteArray
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.Transient
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray
import kotlin.String

/**
 * Stores all credentials that a subject has received
 */
interface SubjectCredentialStore {

    /**
     * Implementations should store [entry] in a secure way, and return it for future reference.
     * Passed entries hold credentials that have been validated before, see [HolderAgent.storeAccepted], built e.g.
     * with [StoreEntry.fromPreparedCredential].
     */
    suspend fun storeCredential(entry: StoreEntry): KmmResult<StoreEntry>


    /**
     * Return all stored credentials.
     * Selective Disclosure: Specify list of credential schemes in [credentialSchemes].
     */
    suspend fun getCredentials(credentialSchemes: Collection<CredentialScheme>? = null)
            : KmmResult<List<StoreEntry>>

    @Serializable
    sealed interface StoreEntry {
        val credentialFormat: CredentialFormatEnum
        val renewalInfo: CredentialRenewalInfo?
        val issuer: Certificate?
        val schemeIdentifier: String
        suspend fun resolveScheme(): CredentialScheme

        @Serializable
        data class Vc(
            @SerialName("vc-serialized")
            val vcSerialized: String,
            @SerialName("vc")
            val vc: VerifiableCredentialJws,
            @SerialName("credential-renewal-info")
            override val renewalInfo: CredentialRenewalInfo? = null,
            @Serializable(with = Base64X509CertificateSerializer::class)
            override val issuer: Certificate? = null,
            /** See [VcJwtCredentialScheme.vcType] or `vc.vc.type` */
            @SerialName("scheme-identifier")
            override val schemeIdentifier: String
        ) : StoreEntry {

            override suspend fun resolveScheme(): CredentialScheme =
                AttributeIndex.resolveIdentifier(schemeIdentifier, PLAIN_JWT)

            override val credentialFormat: CredentialFormatEnum = CredentialFormatEnum.JWT_VC

            companion object {
                /** Parses from a serialized JWS with payload [VerifiableCredentialJws] */
                fun fromString(
                    input: String
                ): KmmResult<Vc> = catching {
                    JwsCompact<JwsHeaderRfc7515, VerifiableCredentialJws>(input).let { vcJws ->
                        Vc(
                            vcSerialized = input,
                            vc = vcJws.payload,
                            renewalInfo = null,
                            issuer = vcJws.header.parseCertificateChain()?.leaf,
                            schemeIdentifier = vcJws.payload.vc.type.first { it != VERIFIABLE_CREDENTIAL },
                        )
                    }
                }
            }
        }

        @Serializable
        data class SdJwt(
            @SerialName("vc-serialized")
            val vcSerialized: String,
            @SerialName("sd-jwt")
            val sdJwt: VerifiableCredentialSdJwt,
            /** Map of serialized disclosure item (as [String]) to parsed item (as [SelectiveDisclosureItem]) */
            @SerialName("disclosures")
            val disclosures: Map<String, SelectiveDisclosureItem?>,
            @SerialName("credential-renewal-info")
            override val renewalInfo: CredentialRenewalInfo? = null,
            @Serializable(with = Base64X509CertificateSerializer::class)
            override val issuer: Certificate? = null,
            /** See [SdJwtCredentialScheme.sdJwtType] or `sdJwt.verifiableCredentialType` */
            @SerialName("scheme-identifier")
            override val schemeIdentifier: String
        ) : StoreEntry {

            override suspend fun resolveScheme(): CredentialScheme =
                AttributeIndex.resolveIdentifier(schemeIdentifier, SD_JWT)

            override val credentialFormat: CredentialFormatEnum = CredentialFormatEnum.DC_SD_JWT

            @Transient
            private var decodedCache: SdJwtDecoded? = null

            /**
             * The view of this SD-JWT with all its disclosures applied, from which claims are matched and disclosures
             * selected. Derived from [vcSerialized] on first use, and kept; it is neither serialized nor part of
             * [equals].
             */
            @Throws(IllegalArgumentException::class, CancellationException::class)
            suspend fun decoded(): SdJwtDecoded = decodedCache
                ?: SdJwtDecoded(SdJwtSigned.parseCatching(vcSerialized).getOrThrow()).also { decodedCache = it }

            companion object {
                /** Parses from a serialized [SdJwtSigned] (being a JWS with disclosures appended) */
                suspend fun fromString(
                    input: String
                ): KmmResult<SdJwt> = catching {
                    SdJwtSigned.parseCatching(input).getOrThrow().let { sdJwt ->
                        val payload = sdJwt.jws.getPayload<VerifiableCredentialSdJwt>()
                        SdJwt(
                            vcSerialized = input,
                            sdJwt = payload,
                            disclosures = SdJwtDecoded(sdJwt).validDisclosures,
                            renewalInfo = null,
                            issuer = sdJwt.jws.decodeProtectedHeader<JwsHeaderSdJwtVc>().parseCertificateChain()?.leaf,
                            schemeIdentifier = payload.verifiableCredentialType,
                        )
                    }
                }
            }
        }

        @Serializable
        data class Iso(
            @SerialName("issuer-signed")
            val issuerSigned: IssuerSigned,
            @SerialName("credential-renewal-info")
            override val renewalInfo: CredentialRenewalInfo? = null,
            @Serializable(with = Base64X509CertificateSerializer::class)
            override val issuer: Certificate? = null,
            /** See [IsoMdocCredentialScheme.isoDocType] or `issuerSigned.issuerAuth.payload.docType` */
            @SerialName("scheme-identifier")
            override val schemeIdentifier: String
        ) : StoreEntry {

            override suspend fun resolveScheme(): CredentialScheme =
                AttributeIndex.resolveIdentifier(schemeIdentifier, ISO_MDOC)

            override val credentialFormat: CredentialFormatEnum = CredentialFormatEnum.MSO_MDOC

            companion object {
                /**
                 * Parses from a base64url-encoded (as in OpenID4VCI 1.0, A.2.4), or base64-encoded, CBOR-encoded
                 * [IssuerSigned]
                 */
                fun fromString(
                    input: String
                ): KmmResult<Iso> = catching {
                    coseCompliantSerializer.decodeFromByteArray<IssuerSigned>(input.decodeToByteArray(Base64())).let {
                        Iso(
                            issuerSigned = it,
                            renewalInfo = null,
                            issuer = it.issuerAuth.issuerCertificate(),
                            schemeIdentifier = requireNotNull(it.issuerAuth.payload?.docType) {
                                "docType missing from issuerAuth"
                            },
                        )
                    }
                }
            }
        }

        /**
         * Whether this credential is bound to a holder key: an SD-JWT VC with a `cnf` (SD-JWT VC, 2.2.2.3), an mdoc
         * with a `deviceKeyInfo` in its MSO (ISO/IEC FDIS 18013-5:2026, 11.4.2), and a VC-JWT with a `did:key` in its
         * `sub`. Also if its [holderKey] can't be read.
         */
        fun isHolderBound(): Boolean = when (this) {
            is Vc -> vc.isHolderBound()
            is SdJwt -> sdJwt.isHolderBound()
            // without an MSO, nothing tells that it is not bound to a key
            is Iso -> issuerSigned.issuerAuth.payload?.isHolderBound() ?: true
        }

        /**
         * The key this credential is bound to: the `cnf` key of an SD-JWT VC, the `deviceKey` of an mdoc, and the
         * `did:key` in the `sub` of a VC-JWT. `null` if it is not holder-bound, see [isHolderBound], or if its key can't
         * be read, e.g. a `cnf` with a `kid` instead of a `jwk`.
         */
        fun holderKey(): PublicKey? = when (this) {
            is Vc -> vc.holderKey()
            is SdJwt -> sdJwt.holderKey()
            is Iso -> issuerSigned.issuerAuth.payload?.holderKey()
        }

        @Deprecated("Has been renamed to calcDcApiId() and moved to DcApiHolder")
        @Throws(IllegalArgumentException::class, CancellationException::class)
        suspend fun getDcApiId(): String = when (this) {
            is Vc -> vc.jwtId
            is SdJwt -> sdJwt.jwtId
                ?: joseCompliantSerializer.encodeToString(sdJwt).toByteArray().sha256().toHexString()

            is Iso -> coseCompliantSerializer.encodeToByteArray(issuerSigned).sha256().toHexString()
        }

        companion object {
            /**
             * The entry for the credential of [prepared], to pass to [SubjectCredentialStore.storeCredential], built from
             * what its validation verified, see [CredentialValidationResult.unacceptedCredential]: also for a rejected
             * but intact credential, so store it only if its report is accepted, or the user accepted it, see
             * [HolderAgent.storeAccepted] and [HolderAgent.storeAfterUserConsent].
             * Fails for a credential that is not intact.
             */
            fun fromPreparedCredential(prepared: PreparedCredentialStorage): KmmResult<StoreEntry> = catching {
                val validated = requireNotNull(prepared.validation.unacceptedCredential) {
                    "The credential is not intact"
                }
                when (val credential = checkNotNull(prepared.credential)) {
                    is Holder.StoreCredentialInput.Vc -> Vc(
                        vcSerialized = credential.vcJws,
                        vc = (validated as ValidatedCredential.VcJwt).credential,
                        renewalInfo = prepared.renewalInfo,
                        issuer = credential.signedVcJws.header.parseCertificateChain()?.leaf,
                        schemeIdentifier = credential.scheme.vcType,
                    )

                    is Holder.StoreCredentialInput.SdJwt -> SdJwt(
                        vcSerialized = credential.vcSdJwt,
                        sdJwt = (validated as ValidatedCredential.SdJwtVc).credential,
                        disclosures = validated.decoded.validDisclosures,
                        renewalInfo = prepared.renewalInfo,
                        issuer = credential.signedSdJwtVc.jws.decodeProtectedHeader<JwsHeaderSdJwtVc>()
                            .parseCertificateChain()?.leaf,
                        schemeIdentifier = credential.scheme.sdJwtType,
                    )

                    is Holder.StoreCredentialInput.Iso -> Iso(
                        issuerSigned = (validated as ValidatedCredential.IsoMdoc).issuerSigned,
                        renewalInfo = prepared.renewalInfo,
                        issuer = credential.issuerSigned.issuerAuth.issuerCertificate(),
                        schemeIdentifier = credential.scheme.isoDocType,
                    )
                }
            }
        }
    }
}

/**
 * The issuer certificate of an ISO credential, the first one of the `x5chain` in the unprotected bucket of [this]
 * `issuerAuth`.
 */
private fun CoseSign1<CoseHeaderMdoc, *>.issuerCertificate(): Certificate? =
    header.certificateChain?.takeIf { CoseHeaderLabels.CERTIFICATE_CHAIN in unprotectedLabels }
        ?.firstOrNull()?.let { Certificate.fromAsn1(it) }

/**
 * Holds all information needed to refresh a credential, pass it to `OpenId4VciClient.refreshCredentialReturningResult`.
 */
@Serializable
data class CredentialRenewalInfo(
    /** Even if refresh token is not returned, other properties are used to initiate full re-issuance process */
    val refreshToken: String?,
    val issuerMetadata: IssuerMetadata,
    val oauthMetadata: OAuth2AuthorizationServerMetadata,
    val credentialFormat: SupportedCredentialFormat,
    val credentialIdentifier: String,
)
