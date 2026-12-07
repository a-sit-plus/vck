package at.asitplus.wallet.lib.openid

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

import at.asitplus.openid.AuthenticationRequestParameters
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.RequestedCredential
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.HolderKeyResolver
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.agent.RandomSource
import at.asitplus.wallet.lib.data.AtomicAttribute2023
import at.asitplus.wallet.lib.data.ConstantIndex
import at.asitplus.wallet.lib.jws.ConfirmationClaim
import at.asitplus.wallet.lib.jws.JwsHeaderNone
import at.asitplus.wallet.lib.jws.JwsHeaderOpenId4VpRequest
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import at.asitplus.wallet.lib.jws.JwsKeyReference
import at.asitplus.wallet.lib.jws.JwtPayloadVerifierAttestation
import at.asitplus.wallet.lib.jws.SignJwt
import at.asitplus.wallet.lib.oauth2.FakeHttpStack
import at.asitplus.wallet.lib.oauth2.scripted
import at.asitplus.wallet.lib.oidvci.OAuth2Exception
import at.asitplus.wallet.lib.openid.DummyCredentialDataProvider.issueAndStorePlainJwt
import at.asitplus.wallet.lib.validation.RelyingPartyTrustAnchors
import at.asitplus.wallet.lib.validation.RelyingPartyValidator
import at.asitplus.wallet.lib.validation.TrustPolicy
import at.asitplus.wallet.lib.validation.ValidatedPresentation
import at.asitplus.wallet.lib.validation.ValidationDecision
import at.asitplus.wallet.lib.validation.VerifierAttesters
import com.benasher44.uuid.uuid4
import io.kotest.assertions.throwables.shouldNotThrowAny
import io.kotest.matchers.collections.shouldNotBeEmpty
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.ktor.http.URLBuilder
import io.ktor.http.Url
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonElement
import kotlin.time.Clock
import kotlin.time.Duration.Companion.seconds
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject

val VerifierAttestationTest by matrixSuite {

    fixture {
        runBlocking {
            val holderKeyMaterial: KeyMaterial = EphemeralKeyWithoutCert()
            val holderAgent = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKeyMaterial)).also {
                issueAndStorePlainJwt(it, holderKeyMaterial)
            }
            val verifierKey = EphemeralKeyWithoutCert()
            object {
                val holderAgent = holderAgent
                val verifierKeyMaterial: KeyMaterial = verifierKey
                val clientId: String = "${uuid4()}"
                val redirectUrl: String = "https://example.com/rp/${uuid4()}"
                val walletUrl: String = "https://example.com/wallet/${uuid4()}"
            }
        }
    } - {

        "test with request object and Attestation JWT" {
            val sprsKeyMaterial = EphemeralKeyWithoutCert()
            val attestationJwt = buildAttestationJwt(sprsKeyMaterial, it.clientId, it.verifierKeyMaterial)
            val verifierOid4vp = OpenId4VpVerifier(
                keyMaterial = it.verifierKeyMaterial,
                clientIdScheme = ClientIdScheme.VerifierAttestation(attestationJwt, it.redirectUrl),
                presentationPolicy = testPresentationPolicy,
            )
            val authnRequestWithRequestObject = verifierOid4vp.createAuthnRequest(
                requestOptionsAtomicAttribute(), CreationOptions.SignedRequestByValue(it.walletUrl)
            ).getOrThrow().url

            val holderOid4vp = OpenId4VpHolder(
                holder = it.holderAgent,
                relyingPartyValidator = trustingAttester(sprsKeyMaterial),
                randomSource = RandomSource.Default,
            )
            val authnResponse = holderOid4vp.createAuthorizationResponse(authnRequestWithRequestObject).getOrThrow()
                .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()

            verifierOid4vp.validateAuthnResponse(authnResponse.url).getOrThrow()
                .singleAcceptedPresentation()
                .shouldBeInstanceOf<ValidatedPresentation.VpJwt>().apply {
                    credentials.shouldNotBeEmpty().map { it.credential }.forEach {
                        it.vc.credentialSubject.shouldBeInstanceOf<JsonElement>().also { credentialSubject ->
                            shouldNotThrowAny {
                                AtomicAttribute2023.fromJsonElement(credentialSubject)
                            }
                        }
                    }
                }
        }

        "reject a verifier attestation without iss, which does not decode, as invalid_request" {
            val sprsKeyMaterial = EphemeralKeyWithoutCert()
            val attestationWithoutIss = SignJwt<JsonObject>(sprsKeyMaterial, JwsHeaderNone())(
                null,
                JsonObject(
                    joseCompliantSerializer.encodeToJsonElement(
                        JwtPayloadVerifierAttestation.serializer(),
                        attestationPayload(it.clientId, it.verifierKeyMaterial),
                    ).jsonObject - "iss"
                ),
                JsonObject.serializer(),
            ).getOrThrow().raw
            val verifierOid4vp = OpenId4VpVerifier(
                keyMaterial = it.verifierKeyMaterial,
                clientIdScheme = ClientIdScheme.VerifierAttestation(
                    buildAttestationJwt(sprsKeyMaterial, it.clientId, it.verifierKeyMaterial),
                    it.redirectUrl,
                ),
                presentationPolicy = testPresentationPolicy,
            )
            val requestUrl = verifierOid4vp.createAuthnRequest(
                requestOptionsAtomicAttribute(), CreationOptions.SignedRequestByValue(it.walletUrl)
            ).getOrThrow().url
            val requestObject = JwsCompact<JwsHeaderOpenId4VpRequest, AuthenticationRequestParameters>(
                Url(requestUrl).parameters["request"].shouldNotBeNull()
            )
            val requestWithoutIss = SignJwt<JwsHeaderOpenId4VpRequest, AuthenticationRequestParameters>(
                it.verifierKeyMaterial,
                { key -> JwsKeyReference.VerifierAttestation(attestationWithoutIss, key.jsonWebKey) },
                JwsHeaderOpenId4VpRequest,
            )(
                requestObject.header.type,
                requestObject.payload,
                AuthenticationRequestParameters.serializer(),
            ).getOrThrow()
            val tamperedUrl = URLBuilder(requestUrl).apply {
                parameters["request"] = requestWithoutIss.toString()
            }.buildString()
            val holderOid4vp = OpenId4VpHolder(
                holder = it.holderAgent,
                relyingPartyValidator = trustingAttester(sprsKeyMaterial),
                randomSource = RandomSource.Default,
            )

            val result = holderOid4vp.createAuthorizationResponse(tamperedUrl)

            result.exceptionOrNull().shouldBeInstanceOf<OAuth2Exception.InvalidRequest>()
        }

        "test with request object and Attestation JWT of an untrusted attester" {
            val attestationJwt = buildAttestationJwt(EphemeralKeyWithoutCert(), it.clientId, it.verifierKeyMaterial)
            val verifierOid4vp = OpenId4VpVerifier(
                keyMaterial = it.verifierKeyMaterial,
                clientIdScheme = ClientIdScheme.VerifierAttestation(attestationJwt, it.redirectUrl),
            )
            val authnRequestWithRequestObject = verifierOid4vp.createAuthnRequest(
                requestOptionsAtomicAttribute(), CreationOptions.SignedRequestByValue(it.walletUrl)
            ).getOrThrow().url
            val holderOid4vp = OpenId4VpHolder(
                holder = it.holderAgent,
                relyingPartyValidator = trustingAttester(EphemeralKeyWithoutCert()),
                randomSource = RandomSource.Default,
            )

            FakeHttpStack(scripted()).execute(
                OpenId4VpProtocolClient(holderOid4vp).prepareAuthorizationResponse(
                    authnRequestWithRequestObject,
                    testPresentationPolicy.copy(trust = TrustPolicy.RequireAuthorizedSigner),
                )
            ).validationReport.decision shouldBe ValidationDecision.REJECTED
        }
    }
}


/** Trusts the verifier attestations signed by [attester]. */
private fun trustingAttester(attester: KeyMaterial) = RelyingPartyValidator(
    trust = RelyingPartyTrustAnchors(verifierAttesters = VerifierAttesters(keys = { setOf(attester.publicKey) }))
)

private fun requestOptionsAtomicAttribute() = OpenId4VpRequestOptions(
    presentationRequest = CredentialPresentationRequestBuilder(
        RequestedCredential.VcJwt(ConstantIndex.AtomicAttribute2023)
    ).toDCQLRequest(),
)

private suspend fun buildAttestationJwt(
    sprsKeyMaterial: KeyMaterial,
    clientId: String,
    verifierKeyMaterial: KeyMaterial,
): JwsCompact<JwsHeaderRfc7515, JwtPayloadVerifierAttestation> =
    SignJwt<JwtPayloadVerifierAttestation>(sprsKeyMaterial, JwsHeaderNone())(
        null,
        attestationPayload(clientId, verifierKeyMaterial),
        JwtPayloadVerifierAttestation.serializer(),
    ).getOrThrow()

private fun attestationPayload(clientId: String, verifierKeyMaterial: KeyMaterial) = JwtPayloadVerifierAttestation(
    issuer = "https://attester.example.com",
    subject = clientId,
    issuedAt = Clock.System.now(),
    expiration = Clock.System.now().plus(10.seconds),
    notBefore = Clock.System.now(),
    confirmationClaim = ConfirmationClaim(jsonWebKey = verifierKeyMaterial.jsonWebKey),
)

