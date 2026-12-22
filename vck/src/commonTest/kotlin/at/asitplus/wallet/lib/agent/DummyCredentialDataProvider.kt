package at.asitplus.wallet.lib.agent

/*
 * Software Name : VC-K
 * SPDX-FileCopyrightText: Copyright (c) A-SIT Plus GmbH
 * SPDX-License-Identifier: Apache-2.0
 *
 * Modifications: Credential subject is now a JsonElement
 * SPDX-FileCopyrightText: Copyright (c) Orange Business
 *
 * This software is distributed under the Apache License 2.0,
 * see the "LICENSE" file for more details
 */

import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.iso.IssuerSignedItem
import at.asitplus.iso.KeyAuthorization
import at.asitplus.openid.OidcUserInfo
import at.asitplus.openid.OidcUserInfoExtended
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.wallet.lib.data.AtomicAttribute2023
import at.asitplus.wallet.lib.data.ConstantIndex
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_DATE_OF_BIRTH
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_FAMILY_NAME
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_GIVEN_NAME
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_PORTRAIT
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.*
import at.asitplus.wallet.lib.data.CredentialRepresentation
import at.asitplus.wallet.lib.data.CredentialScheme
import at.asitplus.wallet.lib.data.IsoMdocCredentialScheme
import at.asitplus.wallet.lib.data.SdJwtCredentialScheme
import at.asitplus.wallet.lib.data.VcJwtCredentialScheme
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.RevocationList
import at.asitplus.wallet.lib.data.toJsonElement
import at.asitplus.wallet.lib.extensions.supportedSdAlgorithms
import at.asitplus.wallet.lib.validation.StatusPolicy
import at.asitplus.wallet.lib.validation.TrustPolicy
import at.asitplus.wallet.lib.validation.ValidationPolicy
import at.asitplus.wallet.lib.validation.firstRejection
import io.github.aakira.napier.Napier
import kotlinx.datetime.LocalDate
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/**
 * Test helper: stores [credential] bound to [key], see [HolderAgent.storeCredentialBoundTo], and fails with the cause of
 * the first check that rejects it. For tests that store credentials only as setup, it checks what the deprecated
 * [Holder.storeCredential] checks for a validator without trust anchors: integrity only, neither status nor time.
 */
internal suspend fun HolderAgent.storeForTest(
    credential: Holder.StoreCredentialInput,
    key: KeyMaterial,
): KmmResult<SubjectCredentialStore.StoreEntry> = catching {
    val policy = ValidationPolicy(
        trust = TrustPolicy.IntegrityOnly,
        status = StatusPolicy.Skip,
        timeLeeway = 300.seconds,
        requireTimeliness = false,
    )
    val result = storeCredentialBoundTo(credential, policy, setOf(key.publicKey)).getOrThrow()
    result.storedEntry ?: throw result.validation.report.firstRejection()
        ?: IllegalStateException("The credential has not been stored")
}

object DummyCredentialDataProvider {

    private val defaultLifetime = 1.minutes

    suspend fun issueAndStoreSdJwt(
        holder: HolderAgent,
        holderKeyMaterial: KeyMaterial,
        issuer: Issuer
    ): SubjectCredentialStore.StoreEntry = holder.storeForTest(
        issueSdJwt(issuer, holderKeyMaterial).toStoreCredentialInput(),
        holderKeyMaterial,
    ).getOrThrow()

    suspend fun issueSdJwt(
        issuer: Issuer,
        holderKeyMaterial: KeyMaterial
    ): Issuer.IssuedCredential = issuer.issueCredential(
        getCredential(
            holderKeyMaterial.publicKey,
            ConstantIndex.AtomicAttribute2023,
            SD_JWT,
        ).getOrThrow()
    ).getOrThrow()

    suspend fun issueAndStoreIsoMdoc(
        holder: HolderAgent,
        holderKeyMaterial: KeyMaterial,
        issuer: Issuer,
        revocationKind: RevocationList.Kind = RevocationList.Kind.STATUS_LIST,
        keyAuthorizations: KeyAuthorization? = null,
    ): SubjectCredentialStore.StoreEntry = holder.storeForTest(
        issueIsoMdoc(issuer, holderKeyMaterial, revocationKind, keyAuthorizations).toStoreCredentialInput(),
        holderKeyMaterial,
    ).getOrThrow()

    suspend fun issueIsoMdoc(
        issuer: Issuer,
        holderKeyMaterial: KeyMaterial,
        revocationKind: RevocationList.Kind = RevocationList.Kind.STATUS_LIST,
        keyAuthorizations: KeyAuthorization? = null,
    ): Issuer.IssuedCredential = issuer.issueCredential(
        (getCredential(
            holderKeyMaterial.publicKey,
            ConstantIndex.AtomicAttribute2023,
            ISO_MDOC,
            revocationKind
        ).getOrThrow() as CredentialToBeIssued.Iso).copy(keyAuthorizations = keyAuthorizations)
    ).getOrThrow()

    suspend fun issueAndStorePlainJwt(
        holder: HolderAgent,
        holderKeyMaterial: KeyMaterial,
        issuer: Issuer
    ): SubjectCredentialStore.StoreEntry = holder.storeForTest(
        issuePlainJwt(issuer, holderKeyMaterial).toStoreCredentialInput(),
        holderKeyMaterial,
    ).getOrThrow()

    suspend fun issuePlainJwt(
        issuer: Issuer,
        holderKeyMaterial: KeyMaterial
    ): Issuer.IssuedCredential = issuer.issueCredential(
        getCredential(
            holderKeyMaterial.publicKey,
            ConstantIndex.AtomicAttribute2023,
            PLAIN_JWT,
        ).getOrThrow()
    ).getOrThrow()

    fun getCredential(
        subjectPublicKey: PublicKey,
        credentialScheme: CredentialScheme,
        representation: CredentialRepresentation,
        revocationKind: RevocationList.Kind = RevocationList.Kind.STATUS_LIST,
    ): KmmResult<CredentialToBeIssued> = catching {
        if (representation != ISO_MDOC && revocationKind != RevocationList.Kind.STATUS_LIST) {
            Napier.w { "Revocation via IdentifierList only defined for ISO - Input ignored!" }
        }
        val expiration = Clock.System.now() + defaultLifetime
        val claims = listOf(
            ClaimToBeIssued(CLAIM_GIVEN_NAME, "Susanne"),
            ClaimToBeIssued(CLAIM_FAMILY_NAME, "Meier"),
            ClaimToBeIssued(CLAIM_DATE_OF_BIRTH, LocalDate.parse("1990-01-01")),
            ClaimToBeIssued(CLAIM_PORTRAIT, Random.nextBytes(32)),
        )
        val subjectId = subjectPublicKey.didEncoded
        when (representation) {
            SD_JWT -> CredentialToBeIssued.VcSd(
                claims = claims,
                expiration = expiration,
                scheme = credentialScheme as SdJwtCredentialScheme,
                subjectPublicKey = subjectPublicKey,
                userInfo = OidcUserInfoExtended.fromOidcUserInfo(OidcUserInfo("subject")).getOrThrow(),
                sdAlgorithm = supportedSdAlgorithms.random()
            )

            PLAIN_JWT -> CredentialToBeIssued.VcJwt(
                subject = AtomicAttribute2023(subjectId, CLAIM_GIVEN_NAME, "Susanne").toJsonElement(),
                expiration = expiration,
                scheme = credentialScheme as VcJwtCredentialScheme,
                subjectPublicKey = subjectPublicKey,
                userInfo = OidcUserInfoExtended.fromOidcUserInfo(OidcUserInfo("subject")).getOrThrow(),
            )

            ISO_MDOC -> CredentialToBeIssued.Iso(
                issuerSignedItems = claims.mapIndexed { index, claim ->
                    issuerSignedItem(claim.name, claim.value, index.toUInt())
                },
                expiration = expiration,
                scheme = credentialScheme as IsoMdocCredentialScheme,
                subjectPublicKey = subjectPublicKey,
                userInfo = OidcUserInfoExtended.fromOidcUserInfo(OidcUserInfo("subject")).getOrThrow(),
                revocationKind = revocationKind,
            )
        }
    }

    fun getCredentialForClaim(
        subjectPublicKey: PublicKey,
        credentialScheme: CredentialScheme,
        representation: CredentialRepresentation,
        claim: ClaimToBeIssued
    ): KmmResult<CredentialToBeIssued> = catching {
        val expiration = Clock.System.now() + defaultLifetime
        when (representation) {
            SD_JWT -> CredentialToBeIssued.VcSd(
                claims = listOf(claim),
                expiration = expiration,
                scheme = credentialScheme as SdJwtCredentialScheme,
                subjectPublicKey = subjectPublicKey,
                userInfo = OidcUserInfoExtended.fromOidcUserInfo(OidcUserInfo("subject")).getOrThrow(),
                sdAlgorithm = supportedSdAlgorithms.random()
            )

            PLAIN_JWT -> throw IllegalArgumentException("PLAIN_JWT")

            ISO_MDOC -> CredentialToBeIssued.Iso(
                issuerSignedItems = listOf(issuerSignedItem(claim.name, claim.value, 0U)),
                expiration = expiration,
                scheme = credentialScheme as IsoMdocCredentialScheme,
                subjectPublicKey = subjectPublicKey,
                userInfo = OidcUserInfoExtended.fromOidcUserInfo(OidcUserInfo("subject")).getOrThrow(),
            )
        }
    }

    private fun issuerSignedItem(name: String, value: Any, digestId: UInt) =
        IssuerSignedItem(
            digestId = digestId,
            random = Random.nextBytes(16),
            elementIdentifier = name,
            elementValue = value
        )
}