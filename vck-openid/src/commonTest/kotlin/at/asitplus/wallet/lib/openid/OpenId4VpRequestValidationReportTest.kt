package at.asitplus.wallet.lib.openid

import at.asitplus.etsi.relyingParty.WrpClaim
import at.asitplus.etsi.relyingParty.WrpConstants
import at.asitplus.etsi.relyingParty.WrpCredential
import at.asitplus.etsi.relyingParty.WrpCredentialMeta
import at.asitplus.etsi.relyingParty.WrpLangString
import at.asitplus.etsi.relyingParty.WrpPayload
import at.asitplus.etsi.relyingParty.WrpStatus
import at.asitplus.etsi.relyingParty.WrpStatusList
import at.asitplus.etsi.relyingParty.WrpSupervisoryAuthority
import at.asitplus.openid.AuthenticationRequestParameters
import at.asitplus.openid.OpenIdConstants
import at.asitplus.openid.RequestParametersFrom
import at.asitplus.openid.truncateToSeconds
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.RequestedCredential
import at.asitplus.wallet.lib.agent.EphemeralKeyWithSelfSignedCert
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.agent.TrustedCertificates
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_GIVEN_NAME
import at.asitplus.wallet.lib.data.JsonClaimReference
import at.asitplus.wallet.lib.jws.JwsContentTypeConstants
import at.asitplus.wallet.lib.jws.JwsHeaderCertOrJwk
import at.asitplus.wallet.lib.jws.JwsHeaderOpenId4VpRequest
import at.asitplus.wallet.lib.jws.SignJwt
import at.asitplus.wallet.lib.validation.CheckOutcome
import at.asitplus.wallet.lib.validation.PreRegisteredClients
import at.asitplus.wallet.lib.validation.RelyingPartyChecks
import at.asitplus.wallet.lib.validation.RelyingPartyTrustAnchors
import at.asitplus.wallet.lib.validation.RelyingPartyValidator
import at.asitplus.wallet.lib.validation.RequestObjectChecks
import at.asitplus.wallet.lib.validation.StatusPolicy
import at.asitplus.wallet.lib.validation.TimelinessException
import at.asitplus.wallet.lib.validation.TrustPolicy
import at.asitplus.wallet.lib.validation.ValidationDecision.ACCEPTED
import at.asitplus.wallet.lib.validation.ValidationDecision.REJECTED
import at.asitplus.wallet.lib.validation.ValidationPolicy
import at.asitplus.wallet.lib.validation.ValidationReport
import com.benasher44.uuid.uuid4
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.minutes

val OpenId4VpRequestValidationReportTest by matrixSuite {

    "a request signed with a certificate of a trusted relying party is accepted" {
        val relyingParty = relyingParty()
        val holder = OpenId4VpHolder(
            holder = HolderAgent(EphemeralKeyWithoutCert()),
            relyingPartyValidator = relyingParty.validator,
        )

        holder.startAuthorizationResponsePreparation(relyingParty.request(), strictPolicy).getOrThrow()
            .validationReport.decision shouldBe ACCEPTED
    }

    "without trust in relying parties, the request is rejected, but can still be answered" {
        val relyingParty = relyingParty()
        val holder = OpenId4VpHolder(HolderAgent(EphemeralKeyWithoutCert()))

        holder.startAuthorizationResponsePreparation(relyingParty.request(), strictPolicy).getOrThrow().apply {
            validationReport.decision shouldBe REJECTED
            validationReport.requestChecks().apply {
                signature shouldBe CheckOutcome.Passed
                clientId shouldBe CheckOutcome.Passed
                trust.outcome.shouldBeInstanceOf<CheckOutcome.Blocked>()
            }
            preparationState.request.parameters.clientId.shouldNotBeNull()
        }
        // Without a policy, trust is not evaluated
        holder.startAuthorizationResponsePreparation(relyingParty.request()).getOrThrow()
    }

    "an expired request object is rejected if timeliness is required" {
        val relyingParty = relyingParty()
        val holder = OpenId4VpHolder(
            holder = HolderAgent(EphemeralKeyWithoutCert()),
            relyingPartyValidator = relyingParty.validator,
        )
        val expired = relyingParty.request(claims = expiredClaims())

        holder.startAuthorizationResponsePreparation(expired, strictPolicy).getOrThrow().validationReport.apply {
            decision shouldBe REJECTED
            requestChecks().timeliness.shouldBeInstanceOf<CheckOutcome.Failed>()
                .throwable.shouldBeInstanceOf<TimelinessException>()
        }
        // The legacy method has never checked exp
        holder.startAuthorizationResponsePreparation(relyingParty.request(claims = expiredClaims())).getOrThrow()
    }

    "an unknown wallet_nonce is rejected" {
        val relyingParty = relyingParty()
        val holder = OpenId4VpHolder(
            holder = HolderAgent(EphemeralKeyWithoutCert()),
            relyingPartyValidator = relyingParty.validator,
        )
        val request = relyingParty.request(claims = mapOf("wallet_nonce" to "unknown"))

        holder.startAuthorizationResponsePreparation(request, strictPolicy).getOrThrow().validationReport.apply {
            decision shouldBe REJECTED
            requestChecks().walletNonce.shouldBeInstanceOf<CheckOutcome.Failed>()
        }
    }

    "a request carrying a registration certificate that can not be validated is rejected" {
        val relyingParty = relyingParty()
        val holder = OpenId4VpHolder(
            holder = HolderAgent(EphemeralKeyWithoutCert()),
            relyingPartyValidator = relyingParty.validator,
        )
        val request = relyingParty.request(
            claims = mapOf("verifier_info" to """[{"format":"registration_cert","data":"not-a-jws"}]""")
        )

        val validation = holder.startAuthorizationResponsePreparation(request, strictPolicy).getOrThrow()

        validation.validationReport.apply {
            decision shouldBe REJECTED
            requestChecks().signature shouldBe CheckOutcome.Passed
            children.single().checks.shouldBeInstanceOf<RelyingPartyChecks>().registration
                .shouldBeInstanceOf<CheckOutcome.Failed>()
        }
        validation.relyingParty.shouldNotBeNull().untrustedRegistrations.shouldBeEmpty()
        // The legacy method has never validated registration certificates
        holder.startAuthorizationResponsePreparation(relyingParty.request(claims = mapOf("verifier_info" to
                """[{"format":"registration_cert","data":"not-a-jws"}]"""))).getOrThrow()
    }

    "the relying party of a request is carried with what its registration certificate says, also if rejected" {
        val relyingParty = relyingParty()
        val holder = OpenId4VpHolder(
            holder = HolderAgent(EphemeralKeyWithoutCert()),
            relyingPartyValidator = relyingParty.validator,
        )
        val payload = registration()
        val wrprc = SignJwt<WrpPayload>(EphemeralKeyWithSelfSignedCert(), JwsHeaderCertOrJwk())(
            "rc-wrp+jwt", payload, WrpPayload.serializer(),
        ).getOrThrow().toString()
        val request = relyingParty.request(registrationCertificate = RelyingPartyRegistrationCertificate(jwt = wrprc))

        val validation = holder.startAuthorizationResponsePreparation(request, strictPolicy).getOrThrow()

        validation.validationReport.decision shouldBe REJECTED
        validation.relyingParty.shouldNotBeNull().apply {
            validation.validationReport.children shouldContain report
            // no anchors of WRPRC providers are configured, so the relying party is not accepted
            this.relyingParty.shouldBeNull()
            untrustedRegistrations shouldBe listOf(payload)
        }
        holder.startAuthorizationResponsePreparation(relyingParty.request(), strictPolicy).getOrThrow()
            .relyingParty.shouldBeNull()
    }

    "a pre-registered client is trusted with the keys registered for it" {
        val relyingParty = relyingParty()
        val clients = PreRegisteredClients {
            if (it == "known-verifier") setOf(relyingParty.keyMaterial.publicKey) else null
        }
        val trust = RelyingPartyTrustAnchors(preRegisteredClients = clients)
        val holder = OpenId4VpHolder(
            holder = HolderAgent(EphemeralKeyWithoutCert()),
            relyingPartyValidator = RelyingPartyValidator(trust = trust),
        )

        holder.startAuthorizationResponsePreparation(
            relyingParty.request(claims = mapOf("client_id" to "known-verifier")),
            strictPolicy,
        ).getOrThrow().validationReport.decision shouldBe ACCEPTED
        holder.startAuthorizationResponsePreparation(
            relyingParty.request(claims = mapOf("client_id" to "unknown-verifier")),
            strictPolicy,
        ).getOrThrow().validationReport.requestChecks().trust.outcome.shouldBeInstanceOf<CheckOutcome.Failed>()
    }

    "a client identifier prefix this library does not evaluate is trusted with the keys its source establishes" {
        val relyingParty = relyingParty()
        suspend fun request() = relyingParty.request(claims = mapOf("client_id" to "did:example:verifier"))
        suspend fun holder(keys: Set<PublicKey>) = OpenId4VpHolder(
            holder = HolderAgent(EphemeralKeyWithoutCert()),
            relyingPartyValidator = RelyingPartyValidator(
                trust = RelyingPartyTrustAnchors(clientIdentifierPrefixes = { keys })
            )
        )

        holder(setOf(relyingParty.keyMaterial.publicKey))
            .startAuthorizationResponsePreparation(request(), strictPolicy).getOrThrow().validationReport.decision shouldBe ACCEPTED
        holder(setOf(EphemeralKeyWithoutCert().publicKey)).startAuthorizationResponsePreparation(request(), strictPolicy)
            .getOrThrow().validationReport.requestChecks().signature.shouldBeInstanceOf<CheckOutcome.Failed>()
    }
}

private val strictPolicy = ValidationPolicy(
    trust = TrustPolicy.RequireAuthorizedSigner,
    status = StatusPolicy.Skip,
    timeLeeway = 5.minutes,
    requireTimeliness = true,
)

/** A registration of a relying party for the requested claim (ETSI TS 119 475 V1.2.1, 5.2.4). */
private fun registration() = WrpPayload(
    name = "Example Shop",
    subjectLegalNames = listOf("Example Shop"),
    subjectIdentifier = "LEI-EXAMPLE",
    country = "AT",
    registryUri = "https://registrar.example.com",
    serviceDescription = listOf(WrpLangString(lang = "en", value = "Sells things")),
    entitlements = listOf(WrpConstants.ENTITLEMENT_SERVICE_PROVIDER),
    privacyPolicy = "https://shop.example.com/privacy",
    infoUris = listOf("https://shop.example.com"),
    supportUris = listOf("https://shop.example.com/support"),
    supervisoryAuthority = WrpSupervisoryAuthority(),
    policyId = listOf(WrpConstants.POLICY_IDENTIFIER),
    certificatePolicy = "https://registrar.example.com/policy",
    iat = Clock.System.now().truncateToSeconds(),
    exp = (Clock.System.now() + 30.days).truncateToSeconds(),
    status = WrpStatus(statusList = WrpStatusList(idx = 0UL, uri = "https://registrar.example.com/status/1")),
    purpose = listOf(WrpLangString(lang = "en", value = "Age verification")),
    credentials = listOf(
        WrpCredential(
            format = "dc+sd-jwt",
            meta = WrpCredentialMeta(vctValues = listOf(AtomicAttribute2023.sdJwtType)),
            claim = listOf(WrpClaim.named(CLAIM_GIVEN_NAME)),
        )
    ),
    intendedUseId = "urn:uuid:${uuid4()}",
    publicBody = false,
)

private fun expiredClaims() = mapOf("exp" to Clock.System.now().epochSeconds - 3600)

private fun ValidationReport.requestChecks() =
    checks.shouldBeInstanceOf<RequestObjectChecks>()

private suspend fun relyingParty(): RelyingParty {
    val keyMaterial = EphemeralKeyWithSelfSignedCert()
    val certificate = keyMaterial.getCertificate().shouldNotBeNull()
    return RelyingParty(
        keyMaterial = keyMaterial,
        certificate = certificate,
        clientIdScheme = ClientIdScheme.CertificateHash(listOf(certificate), "https://example.com/redirect"),
    )
}

/** A relying party with a self-signed certificate, using the client identifier prefix `x509_hash`. */
private class RelyingParty(
    val keyMaterial: KeyMaterial,
    certificate: Certificate,
    clientIdScheme: ClientIdScheme.CertificateHash,
) {
    val verifier = OpenId4VpVerifier(
        keyMaterial = keyMaterial,
        clientIdScheme = clientIdScheme,
    )
    val certificates = TrustedCertificates { setOf(certificate) }
    val validator = RelyingPartyValidator(trust = RelyingPartyTrustAnchors(accessCertificates = certificates))

    /** The parameters of a request this relying party creates, with [registrationCertificate]. */
    suspend fun requestParameters(
        registrationCertificate: RelyingPartyRegistrationCertificate? = null,
    ): AuthenticationRequestParameters {
        val requestUrl = "https://example.com/request"
        val created = verifier.createAuthnRequest(
            OpenId4VpRequestOptions(
                presentationRequest = CredentialPresentationRequestBuilder(
                    RequestedCredential.SdJwt(AtomicAttribute2023, JsonClaimReference(CLAIM_GIVEN_NAME)),
                ).toDCQLRequest(),
                responseMode = OpenIdConstants.ResponseMode.DirectPost,
                responseUrl = "https://example.com/response",
                registrationCertificate = registrationCertificate,
            ),
            CreationOptions.SignedRequestByReference("haip://", requestUrl),
        ).getOrThrow()
        val requestObject = created.loadRequestObject!!(null).getOrThrow()
        return JwsCompact<JwsHeaderOpenId4VpRequest, AuthenticationRequestParameters>(requestObject).payload
    }

    /**
     * A request object of this relying party, signed with its certificate in `x5c`, with [registrationCertificate] and
     * additional [claims].
     */
    suspend fun request(
        claims: Map<String, Any> = emptyMap(),
        registrationCertificate: RelyingPartyRegistrationCertificate? = null,
    ): RequestParametersFrom<AuthenticationRequestParameters> {
        val parameters = requestParameters(registrationCertificate)
        val payload = JsonObject(
            joseCompliantSerializer.encodeToJsonElement(AuthenticationRequestParameters.serializer(), parameters)
                .jsonObject + claims.mapValues { (_, value) ->
                when (value) {
                    is Number -> JsonPrimitive(value)
                    is String if value.startsWith("[") -> Json.parseToJsonElement(value)
                    else -> JsonPrimitive(value.toString())
                }
            }
        )
        val signed = SignJwt<JsonObject>(keyMaterial, JwsHeaderCertOrJwk())(
            JwsContentTypeConstants.OAUTH_AUTHZ_REQUEST,
            payload,
            JsonObject.serializer(),
        ).getOrThrow()
        return RequestParametersFrom.Jws(
            jws = signed.raw,
            parameters = joseCompliantSerializer
                .decodeFromJsonElement(AuthenticationRequestParameters.serializer(), payload),
        )
    }
}
