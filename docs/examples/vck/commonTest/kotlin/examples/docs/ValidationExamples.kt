package examples.docs

import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.HolderKeyResolver
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.agent.validation.StatusListTokenResolver
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.SD_JWT
import at.asitplus.wallet.lib.data.StatusListToken
import at.asitplus.wallet.lib.data.rfc3986.UniformResourceIdentifier
import at.asitplus.wallet.lib.validation.CheckOutcome
import at.asitplus.wallet.lib.validation.CredentialChecks
import at.asitplus.wallet.lib.validation.CredentialTrustScopes
import at.asitplus.wallet.lib.validation.CredentialValidator
import at.asitplus.wallet.lib.validation.RequiredClaimsPolicy
import at.asitplus.wallet.lib.validation.StatusPolicy
import at.asitplus.wallet.lib.validation.StatusValidator
import at.asitplus.wallet.lib.validation.TrustPolicy
import at.asitplus.wallet.lib.validation.ValidationDecision
import at.asitplus.wallet.lib.validation.ValidationPolicy
import at.asitplus.wallet.lib.validation.input
import at.asitplus.wallet.lib.validation.issuance
import at.asitplus.wallet.lib.validation.scheme
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlin.time.Duration.Companion.minutes

/** A holder whose validator has no trust anchors yet, see [statusLists] for its status list tokens. */
class ValidatingHolder(
    private val holderKeyMaterial: KeyMaterial,
    private val statusLists: StatusListTokenResolver,
) {
    /** Stands for the HTTP request of the application that fetches a status list token. */
    private suspend fun fetchStatusListToken(uri: UniformResourceIdentifier): StatusListToken = statusLists(uri)

    // --8<-- [start:credential-validator]
    val credentialValidator = CredentialValidator(
        trustAnchors = CredentialTrustScopes(/* one CredentialTrustScope per credential type, e.g. from a LoTE */),
        statusValidator = StatusValidator(StatusListTokenResolver { uri -> fetchStatusListToken(uri) }),
    )
    val holderAgent = HolderAgent(
        holderKeyResolver = HolderKeyResolver.single(holderKeyMaterial),
        credentialValidator = credentialValidator,
    )
    // --8<-- [end:credential-validator]
}

fun validationPolicy(): ValidationPolicy {
    // --8<-- [start:validation-policy]
    val policy = ValidationPolicy(
    /* (1)! */trust = TrustPolicy.RequireAuthorizedSigner,
    /* (2)! */status = StatusPolicy.ValidateIfPresent(signerTrust = TrustPolicy.RequireAuthorizedSigner),
        timeLeeway = 5.minutes,
    /* (3)! */requireTimeliness = true,
    /* (4)! */requiredClaims = RequiredClaimsPolicy.RequireMandatory,
    )
    // --8<-- [end:validation-policy]
    return policy
}

val ValidationExamples by testSuite {

    test("without trust anchors for its type, the issuer of a credential is not trusted") {
        val issuance = issuance()
        val holder = ValidatingHolder(issuance.holderKey, issuance.statusTokens).holderAgent

        val prepared = holder.prepareCredentialStorageBoundTo(
            input = issuance.issue(SD_JWT).input(),
            scheme = scheme,
            policy = validationPolicy(),
            expectedHolderKeys = setOf(issuance.holderKey.publicKey),
        ).getOrThrow()

        prepared.validation.report.apply {
            decision shouldBe ValidationDecision.REJECTED
            checks.shouldBeInstanceOf<CredentialChecks>().issuerTrust.outcome
                .shouldBeInstanceOf<CheckOutcome.Blocked>()
        }
    }

    test("the policy requires authorized signers, timeliness and the mandatory claims") {
        val policy = validationPolicy()

        policy.apply {
            trust shouldBe TrustPolicy.RequireAuthorizedSigner
            status shouldBe StatusPolicy.ValidateIfPresent(signerTrust = TrustPolicy.RequireAuthorizedSigner)
            requireTimeliness shouldBe true
            requiredClaims shouldBe RequiredClaimsPolicy.RequireMandatory
        }
    }
}
