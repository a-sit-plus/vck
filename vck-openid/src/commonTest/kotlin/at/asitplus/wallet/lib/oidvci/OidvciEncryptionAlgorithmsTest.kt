package at.asitplus.wallet.lib.oidvci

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

import at.asitplus.catching
import at.asitplus.openid.RequestParameters
import at.asitplus.openid.TokenResponseParameters
import at.asitplus.signum.indispensable.josef.JweEncryption
import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.HolderKeyResolver
import at.asitplus.wallet.lib.agent.IssuerAgent
import at.asitplus.wallet.lib.agent.RandomSource
import at.asitplus.wallet.lib.data.AtomicAttribute2023
import at.asitplus.wallet.lib.data.ConstantIndex
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.PLAIN_JWT
import at.asitplus.wallet.lib.data.rfc3986.toUri
import at.asitplus.wallet.lib.oauth2.OAuth2Client
import at.asitplus.wallet.lib.oauth2.SimpleAuthorizationService
import at.asitplus.wallet.lib.openid.AuthenticationResponseResult
import at.asitplus.wallet.lib.openid.DummyOAuth2IssuerCredentialDataProvider
import at.asitplus.wallet.lib.openid.DummyUserProvider
import at.asitplus.wallet.lib.validation.StatusPolicy
import at.asitplus.wallet.lib.validation.TrustPolicy
import at.asitplus.wallet.lib.validation.ValidatedCredential
import at.asitplus.wallet.lib.validation.ValidationPolicy
import com.benasher44.uuid.uuid4
import io.kotest.assertions.throwables.shouldNotThrowAny
import io.kotest.matchers.collections.shouldBeSingleton
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonElement
import kotlin.time.Duration.Companion.minutes

val OidvciEncryptionAlgorithmsTest by matrixSuite {

    fixture {
        object {
            val issuerEnc = JweEncryption.A128CBC_HS256
            val walletEnc = JweEncryption.A128GCM // will not be used, as wallet selects from issuer's algorithm!
            val authorizationService = SimpleAuthorizationService(
                requirePushedAuthorizationRequests = false,
                strategy = CredentialAuthorizationServiceStrategy(setOf(ConstantIndex.AtomicAttribute2023)),
            )
            var issuer = OpenId4VciServer(
                authorizationService = authorizationService,
                issuer = IssuerAgent(
                    keyMaterial = runBlocking { EphemeralKeyWithoutCert() },
                    identifier = "https://issuer.example.com".toUri(),
                    randomSource = RandomSource.Default
                ),
                credentialSchemes = setOf(ConstantIndex.AtomicAttribute2023),
                encryptionService = IssuerEncryptionService(
                    requireResponseEncryption = true, // this is important
                    decryptionKeyMaterial = runBlocking { EphemeralKeyWithoutCert() },
                    supportedJweEncryptionAlgorithms = setOf(issuerEnc)
                ),
            )
            val state = uuid4().toString()

            // The client proves possession of the holder's key, so the holder accepts the credentials bound to it
            val holderKey = runBlocking { EphemeralKeyWithoutCert() }
            val holder = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKey))
            val client = OpenId4VciClient(
                encryptionService = WalletEncryptionService(
                    requestResponseEncryption = true, // this is important
                    requireRequestEncryption = true, // this is important
                    fallbackJweEncryptionAlgorithm = walletEnc
                ),
                proofCreators = listOf(JwtProofCreator(holderKey, "https://wallet.a-sit.plus/app"))
            )
            val oauth2Client = OAuth2Client()
            val integrityOnly = ValidationPolicy(
                trust = TrustPolicy.IntegrityOnly,
                status = StatusPolicy.Skip,
                timeLeeway = 5.minutes,
                requireTimeliness = true,
            )

            suspend fun getToken(scope: String): TokenResponseParameters {
                val authnRequest = oauth2Client.createAuthRequestJar(
                    state = state,
                    scope = scope,
                    resource = issuer.metadata.credentialIssuer
                )
                val input = authnRequest as RequestParameters
                val authnResponse = authorizationService.authorize(input) { catching { DummyUserProvider.user } }
                    .getOrThrow()
                    .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()
                val code = authnResponse.params?.code
                    .shouldNotBeNull()
                val tokenRequest = oauth2Client.createTokenRequestParameters(
                    state = state,
                    authorization = OAuth2Client.AuthorizationForToken.Code(code),
                    scope = scope,
                    resource = issuer.metadata.credentialIssuer
                )
                return authorizationService.token(tokenRequest, null).getOrThrow()
            }

        }
    } - {
        test("wallet encrypts credential request and decrypts credential response") {
            val requestOptions = OpenId4VciClient.RequestOptions(ConstantIndex.AtomicAttribute2023, PLAIN_JWT)
            val credentialFormat = OpenId4VciClient
                .selectSupportedCredentialFormat(requestOptions, it.issuer.metadata)
                .shouldNotBeNull()
            val scope = credentialFormat.scope.shouldNotBeNull()
            val token = it.getToken(scope)

            val request = it.client.createCredential(
                tokenResponse = token,
                metadata = it.issuer.metadata,
                credentialFormat = credentialFormat,
                clientNonce = it.issuer.nonceWithDpopNonce().getOrThrow().response.clientNonce,
            ).getOrThrow().shouldBeSingleton().first()
                .shouldBeInstanceOf<OpenId4VciClient.CredentialRequest.Encrypted>().apply {
                    request.header.encryption shouldBe it.issuerEnc
                }
            it.issuer.credential(
                authorizationHeader = token.toHttpHeaderValue(),
                params = request,
                credentialDataProvider = DummyOAuth2IssuerCredentialDataProvider,
            ).getOrThrow().apply {
                shouldBeInstanceOf<OpenId4VciServer.CredentialResponse.Encrypted>().apply {
                    response.header.encryption shouldBe it.issuerEnc
                }
                it.client.decodeCredentialResponse(this, request, PLAIN_JWT).getOrThrow().shouldBeSingleton().first()
                    .prepareCredentialStorage(it.holder, ConstantIndex.AtomicAttribute2023, it.integrityOnly)
                    .getOrThrow().validation.credential
                    .shouldBeInstanceOf<ValidatedCredential.VcJwt>().apply {
                        credential.vc.credentialSubject.shouldBeInstanceOf<JsonElement>().also { credentialSubject ->
                            shouldNotThrowAny {
                                AtomicAttribute2023.fromJsonElement(credentialSubject)
                            }
                        }
                    }
            }
        }

        // the encrypted round trip above cannot show these, as they travel inside the encrypted request
        test("wallet announces the issuer's encryption algorithm, and a key id, in the request parameters") {
            WalletEncryptionService(
                requestResponseEncryption = true,
                fallbackJweEncryptionAlgorithm = it.walletEnc,
            ).credentialResponseEncryption(it.issuer.metadata).shouldNotBeNull().apply {
                jweEncryption shouldBe it.issuerEnc
                // OID4VCI: lets the issuer echo it in the JWE `kid` header, so we find the matching private key
                jsonWebKey.keyId.shouldNotBeNull()
            }
        }
    }

}
