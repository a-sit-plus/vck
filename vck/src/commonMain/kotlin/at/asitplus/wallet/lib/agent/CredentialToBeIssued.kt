package at.asitplus.wallet.lib.agent

/*
 * Software Name : VC-K
 * SPDX-FileCopyrightText: Copyright (c) A-SIT Plus GmbH
 * SPDX-License-Identifier: Apache-2.0
 *
 * Modifications: VcJwt subject type changed from CredentialSubject to JsonElement
 * SPDX-FileCopyrightText: Copyright (c) Orange Business
 *
 * This software is distributed under the Apache License 2.0,
 * see the "LICENSE" file for more details
 */

import at.asitplus.iso.IssuerSignedItem
import at.asitplus.iso.KeyAuthorization
import at.asitplus.openid.OidcUserInfoExtended
import at.asitplus.openid.OpenId4VciClaimsPathPointer
import at.asitplus.openid.OpenId4VciClaimsPathPointerSegmentString
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.wallet.lib.data.CredentialScheme
import at.asitplus.wallet.lib.data.IsoMdocCredentialScheme
import at.asitplus.wallet.lib.data.SdJwtCredentialScheme
import at.asitplus.wallet.lib.data.VcJwtCredentialScheme
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.RevocationList
import at.asitplus.wallet.lib.jws.JwsHeaderModifierFun
import at.asitplus.wallet.lib.jws.JwsHeaderSdJwtVc
import kotlinx.serialization.json.JsonElement
import kotlin.jvm.JvmOverloads
import kotlin.jvm.JvmStatic
import kotlin.time.Instant

sealed class CredentialToBeIssued {
    abstract val expiration: Instant
    abstract val scheme: CredentialScheme

    /**
     * The holder key to bind the credential to. `null` issues it without one, which nothing protects from being copied:
     * [IssuerAgent] does so only if the [CredentialScheme.holderKeyBinding] of [scheme] allows it.
     */
    abstract val subjectPublicKey: PublicKey?
    abstract val userInfo: OidcUserInfoExtended

    data class VcJwt(
        /** The `credentialSubject`, whose `id` binds the credential if it is the `did:key` of [subjectPublicKey]. */
        val subject: JsonElement,
        override val expiration: Instant,
        override val scheme: VcJwtCredentialScheme,
        /** The key [subject] identifies, or `null` for a VC-JWT without a holder key, i.e. with no `did:key` in `id`. */
        override val subjectPublicKey: PublicKey?,
        override val userInfo: OidcUserInfoExtended,
    ) : CredentialToBeIssued()

    data class VcSd @JvmOverloads constructor(
        val claims: Collection<ClaimToBeIssued>,
        override val expiration: Instant,
        override val scheme: SdJwtCredentialScheme,
        /** The key for the `cnf` claim, or `null` for an SD-JWT VC without `cnf` (SD-JWT VC, 2.2.2.3). */
        override val subjectPublicKey: PublicKey?,
        override val userInfo: OidcUserInfoExtended,
        /** Implement to add type metadata field */
        val modifyHeader: JwsHeaderModifierFun<JwsHeaderSdJwtVc> = JwsHeaderModifierFun { it },
        val sdAlgorithm: Digest = Digest.SHA256
    ) : CredentialToBeIssued()

    data class Iso @JvmOverloads constructor(
        val issuerSignedItems: List<IssuerSignedItem>,
        /** The `validUntil` of the MSO, or the expiry of the certificate of the issuer, if that is earlier. */
        override val expiration: Instant,
        override val scheme: IsoMdocCredentialScheme,
        /** The device key, or `null` for an mdoc without `deviceKeyInfo` (ISO/IEC FDIS 18013-5:2026, 11.4.2). */
        override val subjectPublicKey: PublicKey?,
        override val userInfo: OidcUserInfoExtended,
        val revocationKind: RevocationList.Kind = RevocationList.Kind.STATUS_LIST,
        val digest: Digest = Digest.SHA256,
        /**
         * The data elements the holder may return signed or MACed by the device key, `null` for none. E.g. approving a
         * QES needs [at.asitplus.csc.bindings.QesApprovalBinding.DATA_ELEMENT_IDENTIFIER] of
         * [at.asitplus.csc.bindings.QesApprovalBinding.NAMESPACE]. Neither it nor its members may be empty, and a name
         * space must be authorized either as a whole or by data element (ISO/IEC FDIS 18013-5:2026, 11.3.4). They need a
         * device key, i.e. a [subjectPublicKey].
         */
        val keyAuthorizations: KeyAuthorization? = null,
    ) : CredentialToBeIssued() {
        init {
            require(keyAuthorizations == null || subjectPublicKey != null) {
                "keyAuthorizations need a device key"
            }
            keyAuthorizations?.run {
                require(namespaces != null || dataElements != null) { "keyAuthorizations must not be empty" }
                require(namespaces?.isEmpty() != true) { "The name spaces of keyAuthorizations must not be empty" }
                require(dataElements?.isEmpty() != true && dataElements.orEmpty().values.none { it.isEmpty() }) {
                    "The data elements of keyAuthorizations must not be empty"
                }
                require(namespaces.orEmpty().none { it in dataElements.orEmpty() }) {
                    "keyAuthorizations must authorize a name space either as a whole or by data element"
                }
            }
        }
    }
}

/**
 * Represents a claim that shall be issued to the holder, i.e., serialized into the appropriate credential format.
 *
 * To issue nested structures in SD-JWT, pass a collection of [ClaimToBeIssued] in [value], or create one from an
 * [OpenId4VciClaimsPathPointer], e.g. `ClaimToBeIssued(OpenId4VciClaimsPathPointer("address", "region"), "Vienna")`.
 *
 * To issue an array of elements, use a collection of [ClaimToBeIssuedArrayElement] in [value].
 *
 * For each claim, one can select if the claim shall be selectively disclosable or otherwise included plain.
 */
data class ClaimToBeIssued @JvmOverloads constructor(
    val name: String,
    val value: Any,
    val selectivelyDisclosable: Boolean = true,
) {
    companion object {
        /**
         * Creates nested claims from [path]. Only string segments are supported; [selectivelyDisclosable] applies to
         * every generated level.
         */
        operator fun invoke(
            path: OpenId4VciClaimsPathPointer,
            value: Any,
            selectivelyDisclosable: Boolean = true,
        ): ClaimToBeIssued = fromPath(
            path = path.map {
                require(it is OpenId4VciClaimsPathPointerSegmentString) {
                    "ClaimToBeIssued paths must contain only string segments"
                }
                it.string
            },
            value = value,
            selectivelyDisclosable = selectivelyDisclosable,
        )

        /** Java-safe variant of [invoke] using string path segments. */
        @JvmStatic
        @JvmOverloads
        fun fromPath(
            path: List<String>,
            value: Any,
            selectivelyDisclosable: Boolean = true,
        ): ClaimToBeIssued {
            require(path.isNotEmpty()) { "ClaimToBeIssued path must not be empty" }
            return path.dropLast(1)
                .foldRight(ClaimToBeIssued(path.last(), value, selectivelyDisclosable)) { name, nested ->
                    ClaimToBeIssued(name, listOf(nested), selectivelyDisclosable)
                }
        }
    }
}

/**
 * Represents an element of an array inside an SD-JWT that shall be issued to the holder.
 * Use this in any collection inside [ClaimToBeIssued.value] to correctly serialize the array.
 */
data class ClaimToBeIssuedArrayElement @JvmOverloads constructor(
    val value: Any,
    val selectivelyDisclosable: Boolean = true,
)
