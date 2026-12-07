package at.asitplus.wallet.lib.openid

import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.RequestedCredential
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.FixedTimePeriodProvider
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.HolderKeyResolver
import at.asitplus.wallet.lib.agent.InMemoryIssuerCredentialStore
import at.asitplus.wallet.lib.agent.Issuer
import at.asitplus.wallet.lib.agent.IssuerAgent
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.agent.RandomSource
import at.asitplus.wallet.lib.agent.StatusListAgent
import at.asitplus.wallet.lib.agent.TestCertificateAuthority
import at.asitplus.wallet.lib.agent.toStoreCredentialInput
import at.asitplus.wallet.lib.agent.validation.StatusListTokenResolver
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_GIVEN_NAME
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation
import at.asitplus.wallet.lib.data.JsonClaimReference
import at.asitplus.wallet.lib.data.MdocClaimReference
import at.asitplus.wallet.lib.data.StatusListJwt
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.StatusListInfo
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.primitives.TokenStatus
import at.asitplus.wallet.lib.data.rfc3986.toUri
import at.asitplus.wallet.lib.openid.DummyCredentialDataProvider.getCredential
import at.asitplus.wallet.lib.validation.CheckOutcome
import at.asitplus.wallet.lib.validation.CredentialChecks
import at.asitplus.wallet.lib.validation.CredentialTrustScope
import at.asitplus.wallet.lib.validation.CredentialTrustScopes
import at.asitplus.wallet.lib.validation.CredentialValidator
import at.asitplus.wallet.lib.validation.ProtocolResponseChecks
import at.asitplus.wallet.lib.validation.StatusValidator
import at.asitplus.wallet.lib.validation.ValidationDecision.ACCEPTED
import at.asitplus.wallet.lib.validation.ValidationDecision.REJECTED
import com.benasher44.uuid.uuid4
import io.kotest.matchers.collections.shouldBeSingleton
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlin.time.Clock

val OpenId4VpValidationReportTest by matrixSuite {

    "the report of a response" - {
        listOf(CredentialRepresentation.SD_JWT, CredentialRepresentation.PLAIN_JWT, CredentialRepresentation.ISO_MDOC)
            .asData(nameFn = { "$it" }) - { representation ->

                "accepts a presentation of a trusted issuer with a valid status" {
                    val issuance = trustedIssuance()
                    val result = issuance.present(representation, issuance.verifier(issuance.validator()))

                    result.validationReport.decision shouldBe ACCEPTED
                    result.presentationValidations.values.shouldBeSingleton().first()
                        .shouldBeSingleton().first().presentation.shouldNotBeNull()
                    result.validationReport.children.shouldBeSingleton().first().children.shouldBeSingleton().first()
                        .checks.shouldBeInstanceOf<CredentialChecks>().status.mechanisms.shouldBeSingleton().first()
                        .observed shouldBe TokenStatus.Valid
                }

                "rejects a revoked credential" {
                    val issuance = trustedIssuance()
                    val result = issuance.present(representation, issuance.verifier(issuance.validator())) {
                        issuance.revoke(it)
                    }

                    result.validationReport.apply {
                        decision shouldBe REJECTED
                        checks.shouldBeInstanceOf<ProtocolResponseChecks>().apply {
                            requestState shouldBe CheckOutcome.Passed
                            submissionRequirements.shouldBeInstanceOf<CheckOutcome.Failed>()
                        }
                        children.shouldBeSingleton().first().apply {
                            decision shouldBe REJECTED
                            children.shouldBeSingleton().first().checks.shouldBeInstanceOf<CredentialChecks>()
                                .status.mechanisms.shouldBeSingleton().first()
                                .outcome.shouldBeInstanceOf<CheckOutcome.Failed>()
                        }
                    }
                }

                "rejects every presentation by default, without trust anchors" {
                    val issuance = trustedIssuance()
                    val result = issuance.present(representation, issuance.verifier(CredentialValidator()))

                    result.validationReport.decision shouldBe REJECTED
                    result.presentationValidations.values.flatten().shouldBeSingleton().first().apply {
                        presentation.shouldBeNull()
                        report.children.shouldBeSingleton().first().checks.shouldBeInstanceOf<CredentialChecks>()
                            .issuerTrust.outcome.shouldBeInstanceOf<CheckOutcome.Blocked>()
                    }
                }
            }
    }
}

private suspend fun trustedIssuance(): TrustedIssuance {
    val ca = TestCertificateAuthority()
    val store = InMemoryIssuerCredentialStore()
    val statusListAgent = StatusListAgent(keyMaterial = ca.issue(), issuerCredentialStore = store)
    val issuer = IssuerAgent(
        keyMaterial = ca.issue(),
        issuerCredentialStore = store,
        identifier = "https://issuer.example.com/".toUri(),
        statusListAgent = statusListAgent,
        randomSource = RandomSource.Default,
    )
    return TrustedIssuance(ca, statusListAgent, issuer, EphemeralKeyWithoutCert())
}

/** An issuer and a status list issuer with certificates of one authority, and a holder. */
private class TrustedIssuance(
    val ca: TestCertificateAuthority,
    val statusListAgent: StatusListAgent,
    val issuer: IssuerAgent,
    val holderKey: KeyMaterial,
) {
    val holder = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKey))

    fun validator() = CredentialValidator(
        trustAnchors = CredentialTrustScopes(
            CredentialTrustScope(
                credentialIdentifiers = with(AtomicAttribute2023) { setOf(vcType, sdJwtType, isoDocType) },
                source = "test issuers",
                issuance = { setOf(ca.certificate) },
                status = { setOf(ca.certificate) },
            )
        ),
        statusValidator = StatusValidator(
            StatusListTokenResolver { StatusListJwt(statusListAgent.issueStatusListJwt(), Clock.System.now()) }
        ),
    )

    suspend fun verifier(credentialValidator: CredentialValidator): OpenId4VpVerifier {
        val clientId = "https://example.com/rp/${uuid4()}"
        return OpenId4VpVerifier(
            keyMaterial = EphemeralKeyWithoutCert(),
            clientIdScheme = ClientIdScheme.RedirectUri(clientId),
            credentialValidator = credentialValidator,
        )
    }

    fun revoke(issued: Issuer.IssuedCredential) {
        val status = when (issued) {
            is Issuer.IssuedCredential.VcJwt -> issued.vc.credentialStatus
            is Issuer.IssuedCredential.VcSdJwt -> issued.sdJwtVc.statusElement
            is Issuer.IssuedCredential.Iso -> issued.issuerSigned.issuerAuth.payload?.status
        }
        val index = status.shouldBeInstanceOf<StatusListInfo>().index
        statusListAgent.revokeCredentialByIndex(FixedTimePeriodProvider.timePeriod, index) shouldBe true
    }

    /** Issues a credential to the holder, and runs a full OpenID4VP flow presenting it to [verifier]. */
    suspend fun present(
        representation: CredentialRepresentation,
        verifier: OpenId4VpVerifier,
        afterIssuance: (Issuer.IssuedCredential) -> Unit = {},
    ): AuthnResponseResult.Success {
        val issued = issuer.issueCredential(
            getCredential(holderKey.publicKey, AtomicAttribute2023, representation).getOrThrow()
        ).getOrThrow()
        afterIssuance(issued)
        holder.storeForTest(issued.toStoreCredentialInput(), holderKey).getOrThrow()
        val authnRequest = verifier.createAuthnRequest(
            OpenId4VpRequestOptions(
                presentationRequest = CredentialPresentationRequestBuilder(
                    when (representation) {
                        // the claim name of the subject of a VC-JWT, see DummyCredentialDataProvider
                        CredentialRepresentation.PLAIN_JWT -> RequestedCredential.VcJwt(
                            AtomicAttribute2023,
                            JsonClaimReference("credentialSubject", "name"),
                        )

                        CredentialRepresentation.SD_JWT -> RequestedCredential.SdJwt(
                            AtomicAttribute2023,
                            JsonClaimReference(CLAIM_GIVEN_NAME),
                        )

                        CredentialRepresentation.ISO_MDOC -> RequestedCredential.Mdoc(
                            AtomicAttribute2023,
                            MdocClaimReference(AtomicAttribute2023, CLAIM_GIVEN_NAME),
                        )
                    }
                ).toDCQLRequest(),
            ),
            CreationOptions.Query("https://example.com/wallet/${uuid4()}")
        ).getOrThrow().url
        val authnResponse = OpenId4VpHolder(holder = holder, randomSource = RandomSource.Default)
            .createAuthorizationResponse(authnRequest).getOrThrow()
            .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()
        return verifier.validateAuthnResponse(authnResponse.url).getOrThrow()
            .shouldBeInstanceOf<AuthnResponseResult.Success>()
    }
}
