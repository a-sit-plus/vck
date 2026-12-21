package examples.docs

import at.asitplus.openid.OidcUserInfo
import at.asitplus.openid.OidcUserInfoExtended
import at.asitplus.wallet.lib.HttpStep
import at.asitplus.wallet.lib.agent.ClaimToBeIssued
import at.asitplus.wallet.lib.agent.CredentialToBeIssued
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.HolderKeyResolver
import at.asitplus.wallet.lib.agent.Issuer
import at.asitplus.wallet.lib.agent.IssuerAgent
import at.asitplus.wallet.lib.agent.RandomSource
import at.asitplus.wallet.lib.agent.toStoreCredentialInput
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_FAMILY_NAME
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_GIVEN_NAME
import at.asitplus.wallet.lib.data.rfc3986.toUri
import at.asitplus.wallet.lib.openid.AuthenticationResponseResult
import at.asitplus.wallet.lib.openid.OpenId4VpHolder
import at.asitplus.wallet.lib.openid.OpenId4VpProtocolClient
import at.asitplus.wallet.lib.validation.StatusPolicy
import at.asitplus.wallet.lib.validation.TrustPolicy
import at.asitplus.wallet.lib.validation.ValidationPolicy
import io.kotest.matchers.nulls.shouldNotBeNull
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes

/** Checks signatures and holder binding, but neither trust nor status: the fixtures have no trust anchors. */
internal val integrityOnlyPolicy = ValidationPolicy(
    trust = TrustPolicy.IntegrityOnly,
    status = StatusPolicy.Skip,
    timeLeeway = 5.minutes,
    requireTimeliness = true,
)

/** An issuer of [AtomicAttribute2023], and a holder that stores what it issues. */
internal class WalletFixture {
    val holderKeyMaterial = EphemeralKeyWithoutCert()
    val holderAgent = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKeyMaterial))
    private val issuer = IssuerAgent(
        keyMaterial = EphemeralKeyWithoutCert(),
        identifier = "https://issuer.example.com/".toUri(),
        randomSource = RandomSource.Default,
    )

    suspend fun issueSdJwt(): Issuer.IssuedCredential = issuer.issueCredential(
        CredentialToBeIssued.VcSd(
            claims = listOf(ClaimToBeIssued(CLAIM_GIVEN_NAME, "Susanne"), ClaimToBeIssued(CLAIM_FAMILY_NAME, "Meier")),
            expiration = Clock.System.now() + 1.minutes,
            scheme = AtomicAttribute2023,
            subjectPublicKey = holderKeyMaterial.publicKey,
            userInfo = OidcUserInfoExtended.fromOidcUserInfo(OidcUserInfo(subject = "subject")).getOrThrow(),
        )
    ).getOrThrow()

    suspend fun storeSdJwt() = apply {
        holderAgent.storeCredentialBoundTo(
            issueSdJwt().toStoreCredentialInput(),
            integrityOnlyPolicy,
            setOf(holderKeyMaterial.publicKey),
        ).getOrThrow().storedEntry.shouldNotBeNull()
    }

    /** Answers [requestUrl], whose request is passed by value, and returns the URL the wallet redirects to. */
    suspend fun respond(requestUrl: String): String {
        val wallet = OpenId4VpHolder(holder = holderAgent, randomSource = RandomSource.Default)
        val preparation = OpenId4VpProtocolClient(wallet).prepareAuthorizationResponse(requestUrl).next().getOrThrow()
        val state = (preparation as HttpStep.Done).value
        return (wallet.finalizeAuthorizationResponse(state).getOrThrow() as AuthenticationResponseResult.Redirect).url
    }
}
