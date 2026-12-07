package at.asitplus.wallet.lib.agent

import at.asitplus.openid.CredentialFormatEnum
import at.asitplus.openid.dcql.DCQLCredentialQueryIdentifier
import at.asitplus.openid.dcql.DCQLCredentialQueryList
import at.asitplus.openid.dcql.DCQLQuery
import at.asitplus.openid.dcql.DCQLSdJwtCredentialMetadataAndValidityConstraints
import at.asitplus.openid.dcql.DCQLSdJwtCredentialQuery
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation
import at.asitplus.wallet.lib.data.CredentialPresentationRequest
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.StatusListInfo
import at.asitplus.wallet.lib.validation.StatusPolicy
import at.asitplus.wallet.lib.validation.TrustPolicy
import at.asitplus.wallet.lib.validation.ValidationPolicy
import at.asitplus.wallet.lib.validation.Issuance
import at.asitplus.wallet.lib.validation.issuance
import at.asitplus.wallet.lib.validation.scheme
import at.asitplus.wallet.lib.validation.status
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant
import kotlin.time.Duration.Companion.seconds

val HolderAgentCredentialOrderTest by matrixSuite {

    "ordering stored credentials" - {
        listOf(CredentialRepresentation.PLAIN_JWT, CredentialRepresentation.SD_JWT, CredentialRepresentation.ISO_MDOC)
            .withHolderKeyTypes()
            .asData(nameFn = { "${it.first}, ${it.second}" }) - { (representation, holderKeyType) ->

                "credentials of the same age keep the order they are stored in" {
                    val issuance = issuance(holderKeyType)
                    val holder = HolderAgent(
                        holderKeyResolver = HolderKeyResolver.single(issuance.holderKey),
                        credentialValidator = issuance.validator(),
                    )
                    val first = holder.store(issuance, representation)
                    val second = holder.store(issuance, representation)

                    val ordered = holder.orderedCredentials()

                    ordered shouldBe listOf(first, second)
                }

                "the oldest credential comes first" {
                    val issuance = issuance(holderKeyType)
                    val holder = HolderAgent(
                        holderKeyResolver = HolderKeyResolver.single(issuance.holderKey),
                        credentialValidator = issuance.validator(),
                    )
                    val newer = holder.store(issuance, representation)
                    val older = holder.store(issuance, representation, issuedAgo = 1.hours)

                    val ordered = holder.orderedCredentials()

                    ordered shouldBe listOf(older, newer)
                }

                "an expired credential comes last, although it is the oldest" {
                    val issuance = issuance(holderKeyType)
                    val holder = HolderAgent(
                        holderKeyResolver = HolderKeyResolver.single(issuance.holderKey),
                        credentialValidator = issuance.validator(),
                    )
                    val expired = holder.store(
                        issuance,
                        representation,
                        issuedAgo = 2.days,
                        expiration = Clock.System.now() - 1.days,
                    )
                    val valid = holder.store(issuance, representation)

                    val ordered = holder.orderedCredentials()

                    ordered shouldBe listOf(valid, expired)
                }

                "a revoked credential is not demoted, as the status is not checked for ordering" {
                    val issuance = issuance(holderKeyType)
                    val holder = HolderAgent(
                        holderKeyResolver = HolderKeyResolver.single(issuance.holderKey),
                        credentialValidator = issuance.validator(),
                    )
                    val revoked = holder.store(issuance, representation) { issuance.revoke(it) }
                    val valid = holder.store(issuance, representation)

                    val ordered = holder.orderedCredentials()

                    ordered shouldBe listOf(revoked, valid)
                }
            }

        "credentials of selectively disclosable types come before an older VC-JWT" {
            val issuance = issuance()
            val holder = HolderAgent(
                holderKeyResolver = HolderKeyResolver.single(issuance.holderKey),
                credentialValidator = issuance.validator(),
            )
            val vcJwt = holder.store(issuance, CredentialRepresentation.PLAIN_JWT, issuedAgo = 1.hours)
            val sdJwt = holder.store(issuance, CredentialRepresentation.SD_JWT)
            val mdoc = holder.store(issuance, CredentialRepresentation.ISO_MDOC)

            val ordered = holder.orderedCredentials()

            ordered shouldBe listOf(sdJwt, mdoc, vcJwt)
        }

        "a valid VC-JWT comes before an expired SD-JWT" {
            val issuance = issuance()
            val holder = HolderAgent(
                holderKeyResolver = HolderKeyResolver.single(issuance.holderKey),
                credentialValidator = issuance.validator(),
            )
            val expiredSdJwt = holder.store(
                issuance,
                CredentialRepresentation.SD_JWT,
                issuedAgo = 2.days,
                expiration = Clock.System.now() - 1.days,
            )
            val vcJwt = holder.store(issuance, CredentialRepresentation.PLAIN_JWT)

            val ordered = holder.orderedCredentials()

            ordered shouldBe listOf(vcJwt, expiredSdJwt)
        }
    }
}

/**
 * Stores a credential of [representation], issued [issuedAgo] before now, as [Issuance.issue] does by default, and
 * valid until [expiration] if given.
 */
private suspend fun HolderAgent.store(
    issuance: Issuance,
    representation: CredentialRepresentation,
    issuedAgo: Duration = 3.minutes,
    expiration: Instant? = null,
    afterIssuance: (Issuer.IssuedCredential) -> Unit = {},
): SubjectCredentialStore.StoreEntry {
    val issued = issuance.issue(representation, issuedAgo, expiration)
    afterIssuance(issued)
    return storeCredentialBoundTo(issued.toStoreCredentialInput(), storePolicy, setOf(issuance.holderKey.publicKey))
        .getOrThrow().storedEntry.shouldNotBeNull()
}

/** Stores revoked credentials too: their order is under test. The validators of these tests have trust anchors. */
private val storePolicy = ValidationPolicy(
    trust = TrustPolicy.RequireAuthorizedSigner,
    status = StatusPolicy.Skip,
    timeLeeway = 300.seconds,
    requireTimeliness = false,
)

private fun Issuance.revoke(issued: Issuer.IssuedCredential) {
    val index = issued.status().shouldBeInstanceOf<StatusListInfo>().index
    statusListAgent.revokeCredentialByIndex(FixedTimePeriodProvider.timePeriod, index) shouldBe true
}

/** The stored credentials in the order they are matched against presentation requests. */
private suspend fun HolderAgent.orderedCredentials() = matchPresentationRequestAgainstCredentialStore(
    CredentialPresentationRequest.DCQLRequest(
        DCQLQuery(
            credentials = DCQLCredentialQueryList(
                DCQLSdJwtCredentialQuery(
                    id = DCQLCredentialQueryIdentifier("any"),
                    format = CredentialFormatEnum.DC_SD_JWT,
                    meta = DCQLSdJwtCredentialMetadataAndValidityConstraints(vctValues = listOf(scheme.sdJwtType)),
                )
            )
        )
    )
).getOrThrow().matchingResult.credentials
