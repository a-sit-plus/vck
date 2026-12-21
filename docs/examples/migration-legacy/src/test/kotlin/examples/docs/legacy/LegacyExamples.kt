package examples.docs.legacy

import at.asitplus.openid.dcql.DCQLClaimsPathPointer
import at.asitplus.openid.dcql.DCQLJwtVcCredentialQuery
import at.asitplus.openid.dcql.DCQLSdJwtCredentialQuery
import at.asitplus.wallet.lib.RequestOptionsCredential
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_DATE_OF_BIRTH
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_FAMILY_NAME
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_GIVEN_NAME
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.PLAIN_JWT
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.SD_JWT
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
import at.asitplus.wallet.lib.agent.Verifier
import at.asitplus.wallet.lib.agent.toStoreCredentialInput
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.ISO_MDOC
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
import at.asitplus.wallet.lib.openid.VpTokenValidationResultDCQL
import at.asitplus.wallet.lib.validation.StatusPolicy
import at.asitplus.wallet.lib.validation.TrustPolicy
import at.asitplus.wallet.lib.validation.ValidationPolicy
import kotlinx.serialization.json.JsonPrimitive
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf

/**
 * The VC-K 9.0 side of the migration guide (docs/docs/migration.md). Each example mirrors one in
 * vck-openid/src/commonTest/kotlin/examples/docs/migration, which does the same with VC-K 10.0.
 */
val LegacyExamples by testSuite {

    test("An SD-JWT VC with optional attribute paths") {
        // --8<-- [start:legacy-request-sd-jwt]
        val presentationRequest = CredentialPresentationRequestBuilder(
            RequestOptionsCredential(
                credentialScheme = AtomicAttribute2023,
                representation = SD_JWT,
                attributePaths = setOf(
                    DCQLClaimsPathPointer(CLAIM_GIVEN_NAME),
                    DCQLClaimsPathPointer(CLAIM_FAMILY_NAME),
                ),
                optionalAttributePaths = setOf(DCQLClaimsPathPointer(CLAIM_DATE_OF_BIRTH)),
            )
        ).toDCQLRequest()
        val requestOptions = OpenId4VpRequestOptions(presentationRequest = presentationRequest)
        // --8<-- [end:legacy-request-sd-jwt]

        requestOptions.presentationRequest shouldBe presentationRequest
        presentationRequest.shouldNotBeNull().dcqlQuery.credentials.single()
            .shouldBeInstanceOf<DCQLSdJwtCredentialQuery>().apply {
                claims.shouldNotBeNull().shouldHaveSize(3)
                claimSets.shouldBeNull() // all three claims are required
            }
    }

    test("A VC-JWT claim is named from the credential subject") {
        // --8<-- [start:legacy-request-vc-jwt]
        val presentationRequest = CredentialPresentationRequestBuilder(
            RequestOptionsCredential(
                credentialScheme = AtomicAttribute2023,
                representation = PLAIN_JWT,
                attributePaths = setOf(DCQLClaimsPathPointer("name")),
            )
        ).toDCQLRequest()
        // --8<-- [end:legacy-request-vc-jwt]

        presentationRequest.shouldNotBeNull().dcqlQuery.credentials.single()
            .shouldBeInstanceOf<DCQLJwtVcCredentialQuery>().apply {
                claims.shouldNotBeNull().single().path shouldBe DCQLClaimsPathPointer("name")
            }
    }

    test("An ISO mdoc data element is requested with a claims path pointer") {
        // --8<-- [start:legacy-request-mdoc]
        val presentationRequest = CredentialPresentationRequestBuilder(
            RequestOptionsCredential(
                credentialScheme = AtomicAttribute2023,
                representation = ISO_MDOC,
                attributePaths = setOf(DCQLClaimsPathPointer(CLAIM_GIVEN_NAME)),
            )
        ).toDCQLRequest()
        // --8<-- [end:legacy-request-mdoc]

        presentationRequest.shouldNotBeNull().dcqlQuery.credentials.single()
            .shouldBeInstanceOf<DCQLIsoMdocCredentialQuery>().claims.shouldNotBeNull().shouldHaveSize(1)
    }

    test("A request over the Digital Credentials API uses the OpenID4VP request options") {
        val dcApiVerifier = DcApiVerifier(
            keyMaterial = EphemeralKeyWithoutCert(),
            clientIdScheme = ClientIdScheme.PreRegistered("verifier", "https://verifier.example/callback"),
        )
        val presentationRequest = CredentialPresentationRequestBuilder(
            RequestOptionsCredential(AtomicAttribute2023, SD_JWT),
        ).toDCQLRequest()

        // --8<-- [start:legacy-dcapi-request]
        val requestOptions = OpenId4VpRequestOptions(
            presentationRequest = presentationRequest,
            responseMode = OpenIdConstants.ResponseMode.DcApi,
            expectedOrigins = listOf("https://verifier.example"),
        )
        val browserRequest = dcApiVerifier.createAuthnRequest(
            requestOptions,
            DcApiCreationOptions.OpenId4VpUnsigned,
        ).getOrThrow()
        // --8<-- [end:legacy-dcapi-request]

        browserRequest.shouldNotBeNull()
    }

    test("A credential is stored as it was issued") {
        val fixture = PresentationFixture()
        val holderKeyMaterial = fixture.holderKeyMaterial
        val issued = fixture.issue()

        // --8<-- [start:legacy-store-credential]
        val holder = HolderAgent(keyMaterial = holderKeyMaterial)
        val storedEntry = holder.storeCredential(
            credential = issued.toStoreCredentialInput(),
        ).getOrThrow()
        // --8<-- [end:legacy-store-credential]

        storedEntry.shouldBeInstanceOf<SubjectCredentialStore.StoreEntry.SdJwt>()
        holder.keyMaterial shouldBe holderKeyMaterial
    }

    test("The verifier reads a disclosed claim from the legacy result") {
        val fixture = PresentationFixture()
        val verifier = fixture.verifier
        val authnResponse = fixture.presentGivenName()

        // --8<-- [start:legacy-verifier-result]
        val result = verifier.validateAuthnResponse(authnResponse.url).getOrThrow() as AuthnResponseResult.Success
    /* (1)! */val vpToken = result.vpTokenResult.getOrThrow() as VpTokenValidationResultDCQL
        val presentation = vpToken.credentialQueryResponseValidations.values.single().single().getOrThrow()
                as Verifier.VerifyPresentationResult.SuccessSdJwt
        val givenName = presentation.reconstructedJsonObject[CLAIM_GIVEN_NAME]
        // --8<-- [end:legacy-verifier-result]

        givenName shouldBe JsonPrimitive("Susanne")
    }

    test("The client_id of proofs is passed to the credential client") {
        val holderKeyMaterial = EphemeralKeyWithoutCert()
        val walletClientId = "https://wallet.example/app"

        // --8<-- [start:legacy-vci-client]
        val protocolClient = OpenId4VciProtocolClient(
            vciClient = OpenId4VciClient(
                clientId = walletClientId,
                proofCreators = listOf(JwtProofCreator(holderKeyMaterial)),
            ),
            oauth2Client = OAuth2ProtocolClient(oAuth2Client = OAuth2Client(clientId = walletClientId)),
        )
        // --8<-- [end:legacy-vci-client]

        protocolClient.oauth2Client.oAuth2Client.clientId shouldBe walletClientId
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
        val holder = HolderAgent(holderKeyMaterial).also { it.storeCredential(issue().toStoreCredentialInput()).getOrThrow() }
        val request = verifier.createAuthnRequest(
            OpenId4VpRequestOptions(
                presentationRequest = CredentialPresentationRequestBuilder(
                    RequestOptionsCredential(AtomicAttribute2023, SD_JWT, attributePaths = setOf(DCQLClaimsPathPointer(CLAIM_GIVEN_NAME)))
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
