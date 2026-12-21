package examples.docs.migration

import at.asitplus.openid.dcql.DCQLClaimsPathPointer
import at.asitplus.openid.dcql.DCQLJwtVcCredentialQuery
import at.asitplus.openid.dcql.DCQLSdJwtCredentialQuery
import at.asitplus.wallet.lib.ClaimSelection
import at.asitplus.wallet.lib.RequestedCredential
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.HolderKeyResolver
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_DATE_OF_BIRTH
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_FAMILY_NAME
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_GIVEN_NAME
import at.asitplus.wallet.lib.data.JsonClaimReference
import at.asitplus.wallet.lib.data.VcDataModelConstants.CREDENTIAL_SUBJECT
import at.asitplus.wallet.lib.oauth2.OAuth2Client
import at.asitplus.wallet.lib.oauth2.OAuth2ProtocolClient
import at.asitplus.wallet.lib.oidvci.JwtProofCreator
import at.asitplus.wallet.lib.oidvci.OpenId4VciClient
import at.asitplus.wallet.lib.oidvci.OpenId4VciProtocolClient
import at.asitplus.wallet.lib.openid.CredentialPresentationRequestBuilder
import at.asitplus.wallet.lib.openid.OpenId4VpRequestOptions
import at.asitplus.openid.OidcUserInfo
import at.asitplus.openid.OidcUserInfoExtended
import at.asitplus.openid.OpenIdConstants
import at.asitplus.openid.dcql.DCQLIsoMdocCredentialQuery
import at.asitplus.wallet.lib.agent.ClaimToBeIssued
import at.asitplus.wallet.lib.agent.CredentialToBeIssued
import at.asitplus.wallet.lib.agent.Issuer
import at.asitplus.wallet.lib.agent.IssuerAgent
import at.asitplus.wallet.lib.agent.RandomSource
import at.asitplus.wallet.lib.agent.SubjectCredentialStore
import at.asitplus.wallet.lib.agent.toStoreCredentialInput
import at.asitplus.wallet.lib.data.rfc3986.toUri
import at.asitplus.wallet.lib.openid.AuthenticationResponseResult
import at.asitplus.wallet.lib.openid.AuthnResponseResult
import at.asitplus.wallet.lib.HttpStep
import at.asitplus.wallet.lib.openid.ClientIdScheme
import at.asitplus.wallet.lib.openid.CreationOptions
import at.asitplus.wallet.lib.openid.OpenId4VpProtocolClient
import at.asitplus.wallet.lib.openid.DcApiCreationOptions
import at.asitplus.wallet.lib.openid.DcApiVerifier
import at.asitplus.wallet.lib.openid.OpenId4VpHolder
import at.asitplus.wallet.lib.openid.OpenId4VpVerifier
import at.asitplus.wallet.lib.validation.StatusPolicy
import at.asitplus.wallet.lib.validation.TrustPolicy
import at.asitplus.wallet.lib.validation.ValidationPolicy
import kotlinx.serialization.json.JsonPrimitive
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes
import at.asitplus.wallet.lib.data.MdocClaimReference
import at.asitplus.wallet.lib.openid.DcApiPresentationRequest
import at.asitplus.wallet.lib.openid.DcApiRequestOptions
import at.asitplus.wallet.lib.validation.ValidatedPresentation
import at.asitplus.wallet.lib.validation.firstRejection
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf

/**
 * The VC-K 10.0 side of the migration guide (docs/docs/migration.md). Each example mirrors one in
 * docs/migration-legacy, which does the same with VC-K 9.0.
 */
val MigrationExamples by testSuite {

    test("An SD-JWT VC with a claim requested only if available") {
        // --8<-- [start:migration-request-sd-jwt]
        val presentationRequest = CredentialPresentationRequestBuilder(
            RequestedCredential.SdJwt(
                scheme = AtomicAttribute2023,
                claims = ClaimSelection.All(
                    required = setOf(
                        JsonClaimReference(CLAIM_GIVEN_NAME),
                        JsonClaimReference(CLAIM_FAMILY_NAME),
                    ),
                    ifAvailable = setOf(JsonClaimReference(CLAIM_DATE_OF_BIRTH)),
                ),
            )
        ).toDCQLRequest()
        val requestOptions = OpenId4VpRequestOptions(presentationRequest = presentationRequest)
        // --8<-- [end:migration-request-sd-jwt]

        requestOptions.presentationRequest shouldBe presentationRequest
        presentationRequest.dcqlQuery.credentials.single().shouldBeInstanceOf<DCQLSdJwtCredentialQuery>().apply {
            claims.shouldNotBeNull().shouldHaveSize(3)
            claimSets.shouldNotBeNull().shouldHaveSize(2) // [all three] or [the two required ones]
        }
    }

    test("A VC-JWT claim is named from the root of the VC") {
        // --8<-- [start:migration-request-vc-jwt]
        val presentationRequest = CredentialPresentationRequestBuilder(
            RequestedCredential.VcJwt(
                scheme = AtomicAttribute2023,
                JsonClaimReference(CREDENTIAL_SUBJECT, "name"),
            )
        ).toDCQLRequest()
        // --8<-- [end:migration-request-vc-jwt]

        presentationRequest.dcqlQuery.credentials.single().shouldBeInstanceOf<DCQLJwtVcCredentialQuery>().apply {
            claims.shouldNotBeNull().single().path shouldBe DCQLClaimsPathPointer(CREDENTIAL_SUBJECT, "name")
        }
    }

    test("An ISO mdoc data element is requested with a claim reference") {
        // --8<-- [start:migration-request-mdoc]
        val presentationRequest = CredentialPresentationRequestBuilder(
            RequestedCredential.Mdoc(
                scheme = AtomicAttribute2023,
                MdocClaimReference(AtomicAttribute2023, CLAIM_GIVEN_NAME),
            )
        ).toDCQLRequest()
        // --8<-- [end:migration-request-mdoc]

        presentationRequest.dcqlQuery.credentials.single()
            .shouldBeInstanceOf<DCQLIsoMdocCredentialQuery>().claims.shouldNotBeNull().shouldHaveSize(1)
    }

    test("A request over the Digital Credentials API has request options of its own") {
        val dcApiVerifier = DcApiVerifier(
            keyMaterial = EphemeralKeyWithoutCert(),
            clientIdScheme = ClientIdScheme.PreRegistered("verifier", "https://verifier.example/callback"),
        )
        val presentationRequest = CredentialPresentationRequestBuilder(
            RequestedCredential.SdJwt(AtomicAttribute2023),
        ).toDCQLRequest()

        // --8<-- [start:migration-dcapi-request]
        val requestOptions = DcApiRequestOptions(
            presentationRequest = DcApiPresentationRequest.Raw(presentationRequest),
            responseMode = OpenIdConstants.ResponseMode.DcApi,
            expectedOrigins = listOf("https://verifier.example"),
        )
        val browserRequest = dcApiVerifier.createAuthnRequest(
            requestOptions,
            DcApiCreationOptions.OpenId4VpUnsigned,
        ).getOrThrow()
        // --8<-- [end:migration-dcapi-request]

        browserRequest.shouldNotBeNull()
    }

    test("A credential is validated against a policy and its holder key before it is stored") {
        val fixture = PresentationFixture()
        val holderKeyMaterial = fixture.holderKeyMaterial
        val issued = fixture.issue()

        // --8<-- [start:migration-store-credential]
        val holder = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKeyMaterial))
        val result = holder.storeCredentialBoundTo(
            credential = issued.toStoreCredentialInput(),
        /* (1)! */policy = ValidationPolicy(
                trust = TrustPolicy.IntegrityOnly,
                status = StatusPolicy.Skip,
                timeLeeway = 5.minutes,
                requireTimeliness = true,
            ),
        /* (2)! */expectedHolderKeys = setOf(holderKeyMaterial.publicKey),
        ).getOrThrow()
    /* (3)! */val storedEntry = result.storedEntry ?: throw checkNotNull(result.validation.report.firstRejection())
        // --8<-- [end:migration-store-credential]

        storedEntry.shouldBeInstanceOf<SubjectCredentialStore.StoreEntry.SdJwt>()
        holder.holderKeyResolver.resolve(holderKeyMaterial.publicKey).getOrThrow() shouldBe holderKeyMaterial
    }

    test("The verifier reads a disclosed claim from the validated presentation") {
        val fixture = PresentationFixture()
        val verifier = fixture.verifier
        val authnResponse = fixture.presentGivenName()

        // --8<-- [start:migration-verifier-result]
        val result = verifier.validateAuthnResponse(authnResponse.url).getOrThrow() as AuthnResponseResult.Success
    /* (1)! */val validation = result.presentationValidations.values.single().single()
        val presentation = (validation.presentation ?: throw checkNotNull(validation.rejection()))
                as ValidatedPresentation.SdJwt
        val givenName = presentation.credential.decoded.reconstructedJsonObject[CLAIM_GIVEN_NAME]
        // --8<-- [end:migration-verifier-result]

        givenName shouldBe JsonPrimitive("Susanne")
    }

    test("The client_id of proofs is passed to the proof creator") {
        val holderKeyMaterial = EphemeralKeyWithoutCert()
        val walletClientId = "https://wallet.example/app"

        // --8<-- [start:migration-vci-client]
        val protocolClient = OpenId4VciProtocolClient(
            openId4VciClient = OpenId4VciClient(
                proofCreators = listOf(JwtProofCreator(holderKeyMaterial, walletClientId)),
            ),
            oauth2ProtocolClient = OAuth2ProtocolClient(oAuth2Client = OAuth2Client(clientId = walletClientId)),
        )
        // --8<-- [end:migration-vci-client]

        protocolClient.shouldNotBeNull()
    }
}

/** A holder with one SD-JWT VC of [AtomicAttribute2023], and a verifier that asks for its given name. */
private class PresentationFixture {
    val holderKeyMaterial = EphemeralKeyWithoutCert()
    val issuer = IssuerAgent(
        keyMaterial = EphemeralKeyWithoutCert(),
        identifier = "https://issuer.example.com/".toUri(),
        randomSource = RandomSource.Default,
    )
    val verifier = OpenId4VpVerifier(
        keyMaterial = EphemeralKeyWithoutCert(),
        clientIdScheme = ClientIdScheme.RedirectUri("https://verifier.example/callback"),
        presentationPolicy = integrityOnly,
    )

    suspend fun issue(): Issuer.IssuedCredential = issuer.issueCredential(
        CredentialToBeIssued.VcSd(
            claims = listOf(ClaimToBeIssued(CLAIM_GIVEN_NAME, "Susanne"), ClaimToBeIssued(CLAIM_FAMILY_NAME, "Meier")),
            expiration = Clock.System.now() + 1.minutes,
            scheme = AtomicAttribute2023,
            subjectPublicKey = holderKeyMaterial.publicKey,
            userInfo = OidcUserInfoExtended.fromOidcUserInfo(OidcUserInfo(subject = "subject")).getOrThrow(),
        )
    ).getOrThrow()

    /** Stores a credential, and answers a request for its given name. */
    suspend fun presentGivenName(): AuthenticationResponseResult.Redirect {
        val holder = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKeyMaterial)).also {
            it.storeCredentialBoundTo(issue().toStoreCredentialInput(), integrityOnly, setOf(holderKeyMaterial.publicKey))
                .getOrThrow().storedEntry.shouldNotBeNull()
        }
        val request = verifier.createAuthnRequest(
            OpenId4VpRequestOptions(
                presentationRequest = CredentialPresentationRequestBuilder(
                    RequestedCredential.SdJwt(AtomicAttribute2023, JsonClaimReference(CLAIM_GIVEN_NAME))
                ).toDCQLRequest(),
            ),
            CreationOptions.Query("https://wallet.example/authorize"),
        ).getOrThrow().url
        val wallet = OpenId4VpHolder(holder = holder, randomSource = RandomSource.Default)
        // The request is passed by value, so preparing the response sends no HTTP request
        val preparation = OpenId4VpProtocolClient(wallet).prepareAuthorizationResponse(request).next().getOrThrow()
        val state = (preparation as HttpStep.Done).value
        return wallet.finalizeAuthorizationResponse(state).getOrThrow() as AuthenticationResponseResult.Redirect
    }
}

/** Checks signatures and holder binding, but neither trust nor status: the fixture has no trust anchors. */
private val integrityOnly = ValidationPolicy(
    trust = TrustPolicy.IntegrityOnly,
    status = StatusPolicy.Skip,
    timeLeeway = 5.minutes,
    requireTimeliness = true,
)
