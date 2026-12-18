package at.asitplus.wallet.lib.oidvci

/*
 * Software Name : VC-K
 * SPDX-FileCopyrightText: Copyright (c) A-SIT Plus GmbH
 * SPDX-License-Identifier: Apache-2.0
 *
 * Modifications:
 * - Credential subject is now a JsonElement
 * SPDX-FileCopyrightText: Copyright (c) Orange Business
 * - Added support for configurable key binding method selection via resolveKeyBindingMethod,
 * allowing the credential request proof JWS header to embed either an inline JsonWebKey (jwk)
 * or a DID URL key identifier (kid), as required by the OID4VCI specification.
 * Exactly one of jwk or kid must be provided; supplying both or neither raises an IllegalArgumentException.
 * The default behaviour (embed jwk inline) is preserved for backward compatibility.
 * SPDX-FileCopyrightText: Copyright (c) Orange Business
 *
 * This software is distributed under the Apache License 2.0,
 * see the "LICENSE" file for more details
 */

import at.asitplus.KmmResult
import at.asitplus.KmmResult.Companion.wrap
import at.asitplus.catching
import at.asitplus.catchingUnwrapped
import at.asitplus.openid.CredentialRequestParameters
import at.asitplus.openid.CredentialRequestProofContainer
import at.asitplus.openid.KeyAttestationRequired
import at.asitplus.openid.OidcUserInfoExtended
import at.asitplus.openid.OpenIdConstants
import at.asitplus.openid.RequestParameters
import at.asitplus.openid.TokenResponseParameters
import at.asitplus.signum.indispensable.io.Base64UrlStrict
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.josef.mldsa.MlDsaJwsSignatureAlgorithms
import at.asitplus.signum.indispensable.josef.toJwsAlgorithm
import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.DefaultZlibService
import at.asitplus.wallet.lib.agent.EphemeralKeyWithSelfSignedCert
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.IssuerAgent
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.agent.RandomSource
import at.asitplus.wallet.lib.agent.TestCertificateAuthority
import at.asitplus.wallet.lib.agent.validation.StatusListTokenResolver
import at.asitplus.wallet.lib.data.AtomicAttribute2023
import at.asitplus.wallet.lib.data.AttributeIndex
import at.asitplus.wallet.lib.data.ConstantIndex
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.PLAIN_JWT
import at.asitplus.wallet.lib.data.MediaTypes
import at.asitplus.wallet.lib.data.StatusListJwt
import at.asitplus.wallet.lib.data.VerifiableCredentialJws
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.StatusListTokenPayload
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.StatusListView
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.primitives.TokenStatus
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.primitives.TokenStatusBitSize
import at.asitplus.wallet.lib.data.rfc3986.UniformResourceIdentifier
import at.asitplus.wallet.lib.data.rfc3986.toUri
import at.asitplus.wallet.lib.defaultJwsAlgorithm
import at.asitplus.wallet.lib.extensions.toStatusList
import at.asitplus.wallet.lib.jws.JwsHeaderCertOrJwk
import at.asitplus.wallet.lib.jws.JwsHeaderIdentifierFun
import at.asitplus.wallet.lib.jws.JwsHeaderJwk
import at.asitplus.wallet.lib.jws.JwsHeaderModifierFun
import at.asitplus.wallet.lib.jws.JwsHeaderOpenId4VciProof
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import at.asitplus.wallet.lib.jws.JwsKeyReference
import at.asitplus.wallet.lib.jws.JwtPayloadKeyAttestation
import at.asitplus.wallet.lib.jws.JwtPayloadOpenId4VciProof
import at.asitplus.wallet.lib.jws.KeyStorageStatus
import at.asitplus.wallet.lib.jws.SignJwt
import at.asitplus.wallet.lib.jws.SignJwtExt
import at.asitplus.wallet.lib.jws.decodeProtectedHeader
import at.asitplus.wallet.lib.oauth2.OAuth2Client
import at.asitplus.wallet.lib.oauth2.SimpleAuthorizationService
import at.asitplus.wallet.lib.oidvci.OpenId4VciClient.KeyAttestationInput
import at.asitplus.wallet.lib.oidvci.OpenId4VciClient.RequestOptions
import at.asitplus.wallet.lib.openid.AuthenticationResponseResult
import at.asitplus.wallet.lib.openid.DummyOAuth2IssuerCredentialDataProvider
import at.asitplus.wallet.lib.openid.HolderKeyType
import at.asitplus.wallet.lib.validation.CheckOutcome
import at.asitplus.wallet.lib.validation.JwtProofChecks
import at.asitplus.wallet.lib.validation.KeyAttestationChecks
import at.asitplus.wallet.lib.validation.KeyAttestationValidator
import at.asitplus.wallet.lib.validation.StatusPolicy
import at.asitplus.wallet.lib.validation.StatusValidator
import at.asitplus.wallet.lib.validation.TrustPolicy
import at.asitplus.wallet.lib.validation.ValidationDecision
import at.asitplus.wallet.lib.validation.ValidationPolicy
import com.benasher44.uuid.uuid4
import io.kotest.assertions.throwables.shouldNotThrowAny
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.collections.shouldNotBeEmpty
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import io.kotest.matchers.types.shouldBeInstanceOf
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject
import kotlin.time.Clock.System
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.minutes

val OidvciAttestationTest by matrixSuite {
    HolderKeyType.entries.asData(nameFn = { "$it" }) - { holderKeyType ->

        fixture {
            object {
                /** The default algorithms for proofs, and the one of the holder key. */
                val proofAlgorithms = holderKeyType.acceptedProofAlgorithms

                // key attestations are signed with a certificate the wallet provider's anchor issued
                // (EUDI TS3, 2.2.2.2)
                val walletProvider = runBlocking { TestCertificateAuthority() }
                val walletProviderKeyMaterial = runBlocking { walletProvider.issue() }
                val authorizationService = SimpleAuthorizationService(
                    requirePushedAuthorizationRequests = false,
                    strategy = CredentialAuthorizationServiceStrategy(AttributeIndex.schemeSet),
                )
                val oauth2Client = OAuth2Client()
                var issuer = OpenId4VciServer(
                    authorizationService = authorizationService,
                    issuer = IssuerAgent(
                        keyMaterial = runBlocking { EphemeralKeyWithoutCert() },
                        identifier = "https://issuer.example.com".toUri(),
                        randomSource = RandomSource.Default
                    ),
                    credentialSchemes = AttributeIndex.schemeSet,
                    proofValidator = ProofValidator(
                        requireKeyAttestation = true, // this is important, to require key attestation
                        supportedAlgorithms = proofAlgorithms,
                        keyAttestationValidator = trusting(walletProvider),
                    )
                )
                val state = uuid4().toString()

                suspend fun getToken(scope: String): TokenResponseParameters {
                    val authnRequest = oauth2Client.createAuthRequestJar(
                        state = state,
                        scope = scope,
                        resource = issuer.metadata.credentialIssuer
                    )
                    val input = authnRequest as RequestParameters
                    val authnResponse = authorizationService.authorize(input) {
                        catching {
                            OidcUserInfoExtended.deserialize("{\"sub\": \"foo\"}").getOrThrow()
                        }
                    }.getOrThrow()
                        .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()
                    val code = authnResponse.params?.code.shouldNotBeNull()
                    val tokenRequest = oauth2Client.createTokenRequestParameters(
                        state = state,
                        authorization = OAuth2Client.AuthorizationForToken.Code(code),
                        scope = scope,
                        resource = issuer.metadata.credentialIssuer
                    )
                    return authorizationService.token(tokenRequest, null).getOrThrow()
                }

                val clientKeyMaterial = runBlocking { holderKeyType.create() }

                val loadKeyAttestation: suspend (
                    KeyAttestationInput,
                ) -> KmmResult<JwsCompact<JwsHeaderRfc7515, JwtPayloadKeyAttestation>> =
                    { input ->
                        catching {
                            SignJwt<JwtPayloadKeyAttestation>(walletProviderKeyMaterial, JwsHeaderCertOrJwk())(
                                type = OpenIdConstants.KEY_ATTESTATION_JWT_TYPE,
                                payload = JwtPayloadKeyAttestation(
                                    issuedAt = System.now(),
                                    expiration = System.now() + 1.days,
                                    attestedKeys = setOf(clientKeyMaterial.jsonWebKey),
                                    nonce = input.clientNonce,
                                    keyStorage = setOf("iso_18045_high"),
                                    userAuthentication = setOf("iso_18045_high"),
                                    certification = "https://example.org/certification/wscd",
                                    keyStorageStatus = KeyStorageStatus(
                                        status = buildJsonObject {
                                            putJsonObject("status_list") {
                                                put("idx", 7)
                                                put("uri", "https://example.org/status/key-storage")
                                            }
                                        },
                                        expiration = System.now() + 31.days,
                                    ),
                                ),
                                serializer = JwtPayloadKeyAttestation.serializer(),
                            ).getOrThrow()
                        }
                    }
                var client = OpenId4VciClient(
                    proofCreators = listOf(
                        AttestationProofCreator(loadKeyAttestation),
                        JwtProofCreator(
                            keyMaterial = clientKeyMaterial,
                            clientId = "https://wallet.a-sit.plus/app",
                            loadKeyAttestation = loadKeyAttestation
                        ),
                    ),
                )

            }
        } - {
            test("use key attestation for proof") {
                val requestOptions = RequestOptions(ConstantIndex.AtomicAttribute2023, PLAIN_JWT)
                val credentialFormat = OpenId4VciClient
                    .selectSupportedCredentialFormat(requestOptions, it.issuer.metadata)
                        .shouldNotBeNull()
                val scope = credentialFormat.scope.shouldNotBeNull()
                val token = it.getToken(scope)
                val clientNonce = it.issuer.nonceWithDpopNonce().getOrThrow().response.clientNonce

                it.client.createCredential(
                    tokenResponse = token,
                    metadata = it.issuer.metadata,
                    credentialFormat = credentialFormat,
                    clientNonce = clientNonce
                ).getOrThrow().forEach { request ->
                    request.shouldBeInstanceOf<OpenId4VciClient.CredentialRequest.Plain>()
                    val credential = it.issuer.credential(
                        authorizationHeader = token.toHttpHeaderValue(),
                        params = request,
                        credentialDataProvider = DummyOAuth2IssuerCredentialDataProvider,
                    ).getOrThrow()
                        .shouldBeInstanceOf<OpenId4VciServer.CredentialResponse.Plain>()
                        .response

                    JwsCompact<JwsHeaderRfc7515, VerifiableCredentialJws>(
                        credential.credentials.shouldNotBeEmpty().first().credentialString.shouldNotBeNull(),
                    ).payload.vc.credentialSubject.shouldBeInstanceOf<JsonElement>().also { credentialSubject ->
                        shouldNotThrowAny {
                            AtomicAttribute2023.fromJsonElement(credentialSubject)
                        }
                    }
                }
            }

            test("reject key attestation in JWT proof, signed by an untrusted key") {
                it.issuer = OpenId4VciServer(
                    authorizationService = it.authorizationService,
                    issuer = IssuerAgent(
                        keyMaterial = EphemeralKeyWithoutCert(),
                        identifier = "https://issuer.example.com".toUri(),
                        randomSource = RandomSource.Default
                    ),
                    credentialSchemes = AttributeIndex.schemeSet,
                    proofValidator = ProofValidator(
                        requireKeyAttestation = true, // this is important, to require key attestation
                        // the client's attestation is signed by walletProviderKeyMaterial, so it must not be accepted
                        keyAttestationValidator = trusting(TestCertificateAuthority()),
                    )
                )

                val requestOptions = RequestOptions(ConstantIndex.AtomicAttribute2023, PLAIN_JWT)
                val credentialFormat = OpenId4VciClient
                    .selectSupportedCredentialFormat(requestOptions, it.issuer.metadata)
                        .shouldNotBeNull()
                val scope = credentialFormat.scope.shouldNotBeNull()
                val token = it.getToken(scope)
                val clientNonce = it.issuer.nonceWithDpopNonce().getOrThrow().response.clientNonce

                it.client.createCredential(
                    tokenResponse = token,
                    metadata = it.issuer.metadata,
                    credentialFormat = credentialFormat,
                    clientNonce = clientNonce
                ).getOrThrow().forEach { request ->
                    request.shouldBeInstanceOf<OpenId4VciClient.CredentialRequest.Plain>()
                    shouldThrow<OAuth2Exception> {
                        it.issuer.credential(
                            authorizationHeader = token.toHttpHeaderValue(),
                            params = request,
                            credentialDataProvider = DummyOAuth2IssuerCredentialDataProvider,
                        ).getOrThrow()
                    }.message shouldContain "key attestation not verified"
                }
            }

            test("reject attestation proof signed by an untrusted key") {
                val validator = ProofValidator(
                    supportedAlgorithms = it.proofAlgorithms,
                    keyAttestationValidator = trusting(it.walletProvider),
                )
                val nonce = validator.nonce().clientNonce
                // a rogue wallet provider signs a well-formed attestation, embedding its own key in the JWS header,
                // so the attestation is self-consistent but not issued by the trusted wallet provider
                val rogueAttestation = buildValidKeyAttestation(
                    signerKeyMaterial = EphemeralKeyWithoutCert(),
                    attestedKey = it.clientKeyMaterial,
                    nonce = nonce,
                )

                shouldThrow<OAuth2Exception> {
                    validator.validateProofExtractSubjectPublicKeys(
                        CredentialRequestParameters(
                            proofs = CredentialRequestProofContainer(attestation = setOf(rogueAttestation.raw))
                        )
                    )
                }.message shouldContain "key attestation not verified"

                // the very same attestation from the trusted wallet provider is accepted, i.e. only the signer differs
                val trustedAttestation = buildValidKeyAttestation(
                    signerKeyMaterial = it.walletProviderKeyMaterial,
                    attestedKey = it.clientKeyMaterial,
                    nonce = nonce,
                )
                validator.validateProofExtractSubjectPublicKeys(
                    CredentialRequestParameters(
                        proofs = CredentialRequestProofContainer(attestation = setOf(trustedAttestation.raw))
                    )
                ) shouldContainExactly listOf(it.clientKeyMaterial.jsonWebKey.toPublicKey())
            }

            test("reject a request with proofs of more than one proof type") {
                val validator = ProofValidator(
                    supportedAlgorithms = it.proofAlgorithms,
                    keyAttestationValidator = trusting(it.walletProvider),
                )
                val nonce = validator.nonce().clientNonce
                val attestation = buildValidKeyAttestation(it.walletProviderKeyMaterial, it.clientKeyMaterial, nonce)
                val jwtProofs = it.clientKeyMaterial.jwtProof(nonce, attestation.raw).proofs.shouldNotBeNull()

                shouldThrow<OAuth2Exception.InvalidCredentialRequest> {
                    validator.validateProofExtractSubjectPublicKeys(
                        CredentialRequestParameters(proofs = jwtProofs.copy(attestation = setOf(attestation.raw)))
                    )
                }.message shouldContain "more than one proof type"

                // each of them alone is accepted, so it is only the combination that is rejected
                validator.validateProofExtractSubjectPublicKeys(
                    CredentialRequestParameters(proofs = CredentialRequestProofContainer(attestation = setOf(attestation.raw)))
                ) shouldContainExactly listOf(it.clientKeyMaterial.jsonWebKey.toPublicKey())
            }

            test("reject a JWT proof signed with an algorithm the issuer does not advertise") {
                val validator = ProofValidator(
                    supportedAlgorithms = setOf(JwsAlgorithm.Signature.ES512),
                    keyAttestationValidator = trusting(it.walletProvider),
                )
                val nonce = validator.nonce().clientNonce
                val attestation = buildValidKeyAttestation(it.walletProviderKeyMaterial, it.clientKeyMaterial, nonce)
                val request = it.clientKeyMaterial.jwtProof(nonce, attestation.raw)

                val exception = shouldThrow<OAuth2Exception> {
                    validator.validateProofExtractSubjectPublicKeys(request)
                }

                validator.validProofTypes()[OpenIdConstants.ProofTypes.JWT].shouldNotBeNull()
                    .supportedSigningAlgorithms shouldBe listOf(JwsAlgorithm.Signature.ES512.identifier)
                exception.message shouldContain "unsupported proof alg"
            }

            test("accept a JWT proof of an ML-DSA-65 key if the issuer advertises ML-DSA-65") {
                val validator = ProofValidator(
                    supportedAlgorithms = setOf(defaultJwsAlgorithm, MlDsaJwsSignatureAlgorithms.ML_DSA_65),
                    keyAttestationValidator = trusting(it.walletProvider),
                )
                val mlDsaKey = HolderKeyType.ML_DSA_65.create()
                val nonce = validator.nonce().clientNonce
                val attestation = buildValidKeyAttestation(it.walletProviderKeyMaterial, mlDsaKey, nonce)

                val keys = validator.validateProofExtractSubjectPublicKeys(mlDsaKey.jwtProof(nonce, attestation.raw))

                validator.validProofTypes()[OpenIdConstants.ProofTypes.JWT].shouldNotBeNull()
                    .supportedSigningAlgorithms.shouldNotBeNull() shouldContain "ML-DSA-65"
                keys shouldContainExactly listOf(mlDsaKey.publicKey)
            }

            test("publish the key storage requirements for both proof types") {
                val requirements = KeyAttestationRequired(
                    keyStorage = listOf("iso_18045_high"),
                    userAuthentication = listOf("iso_18045_moderate", "iso_18045_high"),
                )
                val validator = ProofValidator(
                    requireKeyAttestation = true,
                    keyAttestationValidator = trusting(it.walletProvider),
                    keyAttestationRequirements = requirements,
                )

                validator.validProofTypes().values.map { type -> type.keyAttestationRequired } shouldBe
                    listOf(requirements, requirements)
            }

            test("accept a key attestation meeting the key storage requirements") {
                val validator = ProofValidator(
                    requireKeyAttestation = true,
                    keyAttestationValidator = trusting(it.walletProvider),
                    keyAttestationRequirements = KeyAttestationRequired(
                        keyStorage = listOf("iso_18045_moderate", "iso_18045_high"),
                        userAuthentication = listOf("iso_18045_high"),
                    ),
                )
                val attestation = buildValidKeyAttestation(
                    it.walletProviderKeyMaterial, it.clientKeyMaterial, validator.nonce().clientNonce,
                ) // key_storage and user_authentication are iso_18045_high

                validator.validateProofExtractSubjectPublicKeys(
                    CredentialRequestParameters(proofs = CredentialRequestProofContainer(attestation = setOf(attestation.raw)))
                ) shouldContainExactly listOf(it.clientKeyMaterial.jsonWebKey.toPublicKey())
            }

            test("reject a key attestation not meeting the key storage requirements") {
                listOf(
                    KeyAttestationRequired(keyStorage = listOf("iso_18045_moderate")) to "key_storage",
                    KeyAttestationRequired(userAuthentication = listOf("iso_18045_moderate")) to "user_authentication",
                ).forEach { (requirements, claim) ->
                    val validator = ProofValidator(
                        requireKeyAttestation = true,
                        keyAttestationValidator = trusting(it.walletProvider),
                        keyAttestationRequirements = requirements,
                    )
                    val attestation = buildValidKeyAttestation(
                        it.walletProviderKeyMaterial, it.clientKeyMaterial, validator.nonce().clientNonce,
                    )
                    val params = CredentialRequestParameters(
                        proofs = CredentialRequestProofContainer(attestation = setOf(attestation.raw))
                    )

                    shouldThrow<OAuth2Exception.InvalidProof> {
                        validator.validateProofExtractSubjectPublicKeys(params)
                    }.message.shouldNotBeNull().let { message ->
                        message shouldContain claim
                        message shouldNotContain "iso_18045" // no claim values (ARCHITECTURE.md, Validation)
                    }
                    val keyStorage = validator.validateProofs(params, strictPolicy).proofs.single().report.checks
                        .shouldBeInstanceOf<KeyAttestationChecks>().keyStorage
                    keyStorage.shouldBeInstanceOf<CheckOutcome.Failed>()
                }
            }

            test("accept any key storage without requirements") {
                val validator = ProofValidator(
                    requireKeyAttestation = true,
                    keyAttestationValidator = trusting(it.walletProvider),
                )
                val attestation = buildValidKeyAttestation(
                    it.walletProviderKeyMaterial, it.clientKeyMaterial, validator.nonce().clientNonce,
                ) { copy(keyStorage = setOf("iso_18045_basic"), userAuthentication = setOf("iso_18045_basic")) }
                val params = CredentialRequestParameters(
                    proofs = CredentialRequestProofContainer(attestation = setOf(attestation.raw))
                )

                validator.validateProofs(params, strictPolicy).proofs.single().report.checks
                    .shouldBeInstanceOf<KeyAttestationChecks>().keyStorage shouldBe CheckOutcome.NotApplicable
            }

            test("accept key attestations of any trusted wallet provider with walletProviderAnchors") {
                val trustedAnchor = TestCertificateAuthority()
                val otherTrustedAnchor = TestCertificateAuthority()
                val trustedProvider = trustedAnchor.issue()
                val otherTrustedProvider = otherTrustedAnchor.issue()
                val validator = ProofValidator(
                    keyAttestationValidator = KeyAttestationValidator(
                        walletProviderAnchors = { setOf(trustedAnchor.certificate, otherTrustedAnchor.certificate) },
                    ),
                )

                listOf(trustedProvider, otherTrustedProvider).forEach { provider ->
                    val attestation = buildValidKeyAttestation(
                        signerKeyMaterial = provider,
                        attestedKey = it.clientKeyMaterial,
                        nonce = validator.nonce().clientNonce,
                    )
                    validator.validateProofExtractSubjectPublicKeys(
                        CredentialRequestParameters(
                            proofs = CredentialRequestProofContainer(attestation = setOf(attestation.raw))
                        )
                    ) shouldContainExactly listOf(it.clientKeyMaterial.jsonWebKey.toPublicKey())
                }

                val rogueAttestation = buildValidKeyAttestation(
                    signerKeyMaterial = EphemeralKeyWithSelfSignedCert(),
                    attestedKey = it.clientKeyMaterial,
                    nonce = validator.nonce().clientNonce,
                )
                shouldThrow<OAuth2Exception> {
                    validator.validateProofExtractSubjectPublicKeys(
                        CredentialRequestParameters(
                            proofs = CredentialRequestProofContainer(attestation = setOf(rogueAttestation.raw))
                        )
                    )
                }.message shouldContain "key attestation not verified"
            }

            test("reject key attestation when no trusted verifier is configured") {
                val validator = ProofValidator()
                val attestation = buildValidKeyAttestation(
                    signerKeyMaterial = it.walletProviderKeyMaterial,
                    attestedKey = it.clientKeyMaterial,
                    nonce = validator.nonce().clientNonce,
                )

                shouldThrow<OAuth2Exception> {
                    validator.validateProofExtractSubjectPublicKeys(
                        CredentialRequestParameters(
                            proofs = CredentialRequestProofContainer(attestation = setOf(attestation.raw))
                        )
                    )
                }.message shouldContain "key attestation not verified"
            }

            test("reject key attestation whose key storage status is revoked") {
                val validator = ProofValidator(
                    keyAttestationValidator = trusting(it.walletProvider) { statusListUrl ->
                        buildStatusListToken(statusListUrl, revokedIndex = KEY_STORAGE_STATUS_INDEX)
                    },
                )
                val nonce = validator.nonce().clientNonce
                val attestation = buildValidKeyAttestation(
                    signerKeyMaterial = it.walletProviderKeyMaterial,
                    attestedKey = it.clientKeyMaterial,
                    nonce = nonce,
                )

                shouldThrow<OAuth2Exception> {
                    validator.validateProofExtractSubjectPublicKeys(
                        CredentialRequestParameters(
                            proofs = CredentialRequestProofContainer(attestation = setOf(attestation.raw))
                        )
                    )
                }.message shouldContain "TokenStatus invalid"
            }

            test("accept key attestation whose key storage status is valid") {
                val validator = ProofValidator(
                    keyAttestationValidator = trusting(it.walletProvider) { statusListUrl ->
                        // some other key storage is revoked, but not the one of this attestation
                        buildStatusListToken(statusListUrl, revokedIndex = KEY_STORAGE_STATUS_INDEX + 1)
                    },
                )
                val nonce = validator.nonce().clientNonce
                val attestation = buildValidKeyAttestation(
                    signerKeyMaterial = it.walletProviderKeyMaterial,
                    attestedKey = it.clientKeyMaterial,
                    nonce = nonce,
                )

                validator.validateProofExtractSubjectPublicKeys(
                    CredentialRequestParameters(
                        proofs = CredentialRequestProofContainer(attestation = setOf(attestation.raw))
                    )
                ) shouldContainExactly listOf(it.clientKeyMaterial.jsonWebKey.toPublicKey())
            }

            test("require key attestation for proof, but do not provide one") {
                it.client = OpenId4VciClient(
                    proofCreators = listOf(JwtProofCreator(it.clientKeyMaterial, "https://wallet.a-sit.plus/app"))
                )

                val requestOptions = RequestOptions(ConstantIndex.AtomicAttribute2023, PLAIN_JWT)
                val credentialFormat = OpenId4VciClient
                    .selectSupportedCredentialFormat(requestOptions, it.issuer.metadata)
                    .shouldNotBeNull()
                val scope = credentialFormat.scope.shouldNotBeNull()
                val token = it.getToken(scope)
                val clientNonce = it.issuer.nonceWithDpopNonce().getOrThrow().response.clientNonce

                shouldThrowAny {
                    it.client.createCredential(
                        tokenResponse = token,
                        metadata = it.issuer.metadata,
                        credentialFormat = credentialFormat,
                        clientNonce = clientNonce
                    ).getOrThrow()
                }
            }

            test("reject key attestation if jwt proof signing key is not attested at index zero") {
                it.client = OpenId4VciClient(
                    proofCreators = listOf(
                        JwtProofCreator(
                            keyMaterial = EphemeralKeyWithoutCert(),
                            clientId = "https://wallet.a-sit.plus/app",
                            loadKeyAttestation = it.client::loadTestKeyAttestation
                        )
                    ),
                )
                val requestOptions = RequestOptions(ConstantIndex.AtomicAttribute2023, PLAIN_JWT)
                val credentialFormat = OpenId4VciClient
                    .selectSupportedCredentialFormat(requestOptions, it.issuer.metadata)
                    .shouldNotBeNull()

                shouldThrow<IllegalArgumentException> {
                    it.client.createCredentialProof(
                        metadata = it.issuer.metadata,
                        credentialFormat = credentialFormat,
                        clientNonce = it.issuer.nonceWithDpopNonce().getOrThrow().response.clientNonce,
                    )
                }
            }

            test("attestation proof contains the serialized key attestation") {
                val requestOptions = RequestOptions(ConstantIndex.AtomicAttribute2023, PLAIN_JWT)
                val credentialFormat = OpenId4VciClient
                    .selectSupportedCredentialFormat(requestOptions, it.issuer.metadata)
                    .shouldNotBeNull()

                val proof = it.client.createCredentialProof(
                    metadata = it.issuer.metadata,
                    credentialFormat = credentialFormat,
                    clientNonce = it.issuer.nonceWithDpopNonce().getOrThrow().response.clientNonce,
                )?.proofs.shouldNotBeNull()

                proof.attestation.shouldNotBeNull().shouldNotBeEmpty()
                proof.attestationParsed.shouldNotBeNull().first().payload.keyStorageStatus.shouldNotBeNull()
            }

            test("do not require key attestation for proof, so local error shouldn't matter") {
                it.issuer = OpenId4VciServer(
                    authorizationService = it.authorizationService,
                    issuer = IssuerAgent(
                        keyMaterial = EphemeralKeyWithoutCert(),
                        identifier = "https://issuer.example.com".toUri(),
                        randomSource = RandomSource.Default
                    ),
                    credentialSchemes = AttributeIndex.schemeSet,
                    proofValidator = ProofValidator(
                        requireKeyAttestation = false,
                        keyAttestationValidator = trusting(TestCertificateAuthority()), // not our wallet provider
                    )
                )
                it.client = OpenId4VciClient(
                    proofCreators = listOf(
                        JwtProofCreator(
                            keyMaterial = EphemeralKeyWithoutCert(),
                            clientId = "https://wallet.a-sit.plus/app",
                            loadKeyAttestation = { catchingUnwrapped { TODO() }.wrap() })
                    ),
                )

                val requestOptions = RequestOptions(ConstantIndex.AtomicAttribute2023, PLAIN_JWT)
                val credentialFormat = OpenId4VciClient
                    .selectSupportedCredentialFormat(requestOptions, it.issuer.metadata)
                    .shouldNotBeNull()
                val scope = credentialFormat.scope.shouldNotBeNull()
                val token = it.getToken(scope)
                val clientNonce = it.issuer.nonceWithDpopNonce().getOrThrow().response.clientNonce

                it.client.createCredential(
                    tokenResponse = token,
                    metadata = it.issuer.metadata,
                    credentialFormat = credentialFormat,
                    clientNonce = clientNonce
                ).getOrThrow().forEach { request ->
                    request.shouldBeInstanceOf<OpenId4VciClient.CredentialRequest.Plain>()
                    val credential = it.issuer.credential(
                        authorizationHeader = token.toHttpHeaderValue(),
                        params = request,
                        credentialDataProvider = DummyOAuth2IssuerCredentialDataProvider,
                    ).getOrThrow()
                        .shouldBeInstanceOf<OpenId4VciServer.CredentialResponse.Plain>()
                        .response

                    JwsCompact<JwsHeaderRfc7515, VerifiableCredentialJws>(
                        credential.credentials.shouldNotBeEmpty().first().credentialString.shouldNotBeNull(),
                    ).payload.vc.credentialSubject.shouldBeInstanceOf<JsonElement>().also { credentialSubject ->
                        shouldNotThrowAny {
                            AtomicAttribute2023.fromJsonElement(credentialSubject)
                        }
                    }
                }
            }

            test("report of a JWT proof contains the report of its key attestation, and the attested keys") {
                val validator = ProofValidator(
                    supportedAlgorithms = it.proofAlgorithms,
                    keyAttestationValidator = trusting(it.walletProvider),
                )
                val nonce = validator.nonce().clientNonce
                val keyAttestation = buildValidKeyAttestation(it.walletProviderKeyMaterial, it.clientKeyMaterial, nonce)

                validator.validateProofs(it.clientKeyMaterial.jwtProof(nonce, keyAttestation.raw), strictPolicy).apply {
                    accepted shouldBe true
                    keys shouldContainExactly listOf(it.clientKeyMaterial.jsonWebKey.toPublicKey())
                    proofs.single().report.apply {
                        checks.shouldBeInstanceOf<JwtProofChecks>()
                        children.single().checks.shouldBeInstanceOf<KeyAttestationChecks>()
                        decision shouldBe ValidationDecision.ACCEPTED
                    }
                }
            }

            test("key attestation in a JWT proof needs a server-provided nonce and exp (OpenID4VCI 1.0, F.1, D.1)") {
                val validator = ProofValidator(
                    supportedAlgorithms = it.proofAlgorithms,
                    keyAttestationValidator = trusting(it.walletProvider),
                )
                val nonce = validator.nonce().clientNonce
                val foreignNonce =
                    buildValidKeyAttestation(it.walletProviderKeyMaterial, it.clientKeyMaterial, "foreign")
                val withoutExp = buildValidKeyAttestation(it.walletProviderKeyMaterial, it.clientKeyMaterial, nonce) {
                    copy(expiration = null)
                }

                validator.validateProofs(it.clientKeyMaterial.jwtProof(nonce, foreignNonce.raw), strictPolicy)
                    .proofs.single().report.children.single().checks.shouldBeInstanceOf<KeyAttestationChecks>()
                    .nonce.shouldBeInstanceOf<CheckOutcome.Failed>()
                validator.validateProofs(it.clientKeyMaterial.jwtProof(nonce, withoutExp.raw), strictPolicy)
                    .proofs.single().report.children.single().checks.shouldBeInstanceOf<KeyAttestationChecks>()
                    .parsing.shouldBeInstanceOf<CheckOutcome.Failed>()
            }

            test("key attestation without nonce is accepted in a JWT proof, but not as attestation proof (OpenID4VCI 1.0, D.1, F.3)") {
                val validator = ProofValidator(
                    supportedAlgorithms = it.proofAlgorithms,
                    keyAttestationValidator = trusting(it.walletProvider),
                )
                val nonce = validator.nonce().clientNonce
                val withoutNonce = buildValidKeyAttestation(it.walletProviderKeyMaterial, it.clientKeyMaterial, nonce) {
                    copy(nonce = null)
                }

                validator.validateProofs(it.clientKeyMaterial.jwtProof(nonce, withoutNonce.raw), strictPolicy).apply {
                    accepted shouldBe true
                    proofs.single().report.children.single().checks.shouldBeInstanceOf<KeyAttestationChecks>()
                        .nonce shouldBe CheckOutcome.NotApplicable
                }
                validator.validateProofs(
                    CredentialRequestParameters(proofs = CredentialRequestProofContainer(attestation = setOf(withoutNonce.raw))),
                    strictPolicy,
                ).proofs.single().report.checks.shouldBeInstanceOf<KeyAttestationChecks>()
                    .nonce.shouldBeInstanceOf<CheckOutcome.Failed>()
            }

            test("a rejected proof does not consume its nonce, and a proof that can not be parsed is reported") {
                val validator = ProofValidator(
                    supportedAlgorithms = it.proofAlgorithms,
                    keyAttestationValidator = trusting(it.walletProvider),
                )
                val nonce = validator.nonce().clientNonce
                val untrusted = buildValidKeyAttestation(EphemeralKeyWithSelfSignedCert(), it.clientKeyMaterial, nonce)
                val trusted = buildValidKeyAttestation(it.walletProviderKeyMaterial, it.clientKeyMaterial, nonce)

                validator.validateProofs(it.clientKeyMaterial.jwtProof(nonce, untrusted.raw), strictPolicy)
                    .accepted shouldBe false
                validator.validateProofs(it.clientKeyMaterial.jwtProof(nonce, trusted.raw), strictPolicy)
                    .accepted shouldBe true
                // a payload that is no JSON object, i.e. "[]"
                val unparsable = it.clientKeyMaterial.jwtProof(nonce, trusted.raw).proofs!!.jwt!!.single().toString()
                    .split(".").let { parts -> JwsCompact.Raw("${parts[0]}.W10.${parts[2]}") }
                validator.validateProofs(
                    CredentialRequestParameters(proofs = CredentialRequestProofContainer(jwt = setOf(unparsable))),
                    strictPolicy,
                ).proofs.single().report.checks.shouldBeInstanceOf<JwtProofChecks>()
                    .parsing.shouldBeInstanceOf<CheckOutcome.Failed>()
            }

            test("a JWT proof with more than one of kid, jwk and x5c is rejected (OpenID4VCI 1.0, F.1)") {
                val validator = ProofValidator()
                val nonce = validator.nonce().clientNonce
                val holderKey = EphemeralKeyWithSelfSignedCert()
                val proof = SignJwtExt<JwsHeaderOpenId4VciProof, JwtPayloadOpenId4VciProof>(
                    holderKey,
                    JwsHeaderIdentifierFun { key -> JwsKeyReference.X5c(listOf(key.getCertificate()!!)) },
                    JwsHeaderOpenId4VciProof,
                )(
                    OpenIdConstants.PROOF_JWT_TYPE,
                    JwtPayloadOpenId4VciProof(
                        audience = listOf(PUBLIC_CONTEXT),
                        issuedAt = System.now(),
                        nonce = nonce,
                    ),
                    JwtPayloadOpenId4VciProof.serializer(),
                    JwsHeaderModifierFun { header -> header.copy(jsonWebKey = holderKey.jsonWebKey) },
                ).getOrThrow()

                validator.validateProofs(
                    CredentialRequestParameters(proofs = CredentialRequestProofContainer(jwt = setOf(proof.raw))),
                    strictPolicy,
                ).proofs.single().report.checks.shouldBeInstanceOf<JwtProofChecks>()
                    .parsing.shouldBeInstanceOf<CheckOutcome.Failed>()
            }

            test("a JWT proof whose aud lists the credential issuer among others passes (RFC 7519, 4.1.3)") {
                val validator = ProofValidator()
                val nonce = validator.nonce().clientNonce
                val proof = SignJwt<JwsHeaderOpenId4VciProof, JwtPayloadOpenId4VciProof>(
                    it.clientKeyMaterial,
                    JwsHeaderJwk(),
                    JwsHeaderOpenId4VciProof,
                )(
                    OpenIdConstants.PROOF_JWT_TYPE,
                    JwtPayloadOpenId4VciProof(
                        audience = listOf("https://other.example", PUBLIC_CONTEXT),
                        issuedAt = System.now(),
                        nonce = nonce,
                    ),
                    JwtPayloadOpenId4VciProof.serializer(),
                ).getOrThrow()

                val validation = validator.validateProofs(
                    CredentialRequestParameters(proofs = CredentialRequestProofContainer(jwt = setOf(proof.raw))),
                    strictPolicy,
                )

                validation.proofs.single().report.checks.shouldBeInstanceOf<JwtProofChecks>()
                    .audience shouldBe CheckOutcome.Passed
            }

            test("a JWT proof whose aud does not list the credential issuer fails the audience check") {
                val validator = ProofValidator()
                val nonce = validator.nonce().clientNonce
                val proof = SignJwt<JwsHeaderOpenId4VciProof, JwtPayloadOpenId4VciProof>(
                    it.clientKeyMaterial,
                    JwsHeaderJwk(),
                    JwsHeaderOpenId4VciProof,
                )(
                    OpenIdConstants.PROOF_JWT_TYPE,
                    JwtPayloadOpenId4VciProof(
                        audience = listOf("https://other.example"),
                        issuedAt = System.now(),
                        nonce = nonce,
                    ),
                    JwtPayloadOpenId4VciProof.serializer(),
                ).getOrThrow()

                val validation = validator.validateProofs(
                    CredentialRequestParameters(proofs = CredentialRequestProofContainer(jwt = setOf(proof.raw))),
                    strictPolicy,
                )

                validation.proofs.single().report.checks.shouldBeInstanceOf<JwtProofChecks>()
                    .audience.shouldBeInstanceOf<CheckOutcome.Failed>()
            }

            test("reject key attestation with algorithm not in custom supportedAlgorithms") {
                // ProofValidator restricted to the algorithm of the client's key; the key attestation's RS256 is not
                // in it
                val restrictedValidator = ProofValidator(
                    supportedAlgorithms = setOf(it.clientKeyMaterial.signatureAlgorithm.toJwsAlgorithm()),
                    publicContext = "https://wallet.a-sit.at/credential-issuer",
                    keyAttestationValidator = trusting(it.walletProvider),
                )
                val nonce = restrictedValidator.nonce().clientNonce

                val keyAttestation = buildValidKeyAttestation(
                    signerKeyMaterial = it.walletProviderKeyMaterial,
                    attestedKey = it.clientKeyMaterial,
                    nonce = nonce,
                ).raw.withHeaderAlg(JwsAlgorithm.Signature.RS256)

                val jwtProof = SignJwtExt<JwsHeaderOpenId4VciProof, JwtPayloadOpenId4VciProof>(
                    it.clientKeyMaterial,
                    JwsHeaderJwk(),
                    JwsHeaderOpenId4VciProof,
                ).invoke(
                    OpenIdConstants.PROOF_JWT_TYPE,
                    JwtPayloadOpenId4VciProof(
                        audience = listOf("https://wallet.a-sit.at/credential-issuer"),
                        issuedAt = System.now(),
                        nonce = nonce,
                    ),
                    JwtPayloadOpenId4VciProof.serializer(),
                    JwsHeaderModifierFun { header -> header.copy(keyAttestation = keyAttestation) },
                ).getOrThrow()

                val params = CredentialRequestParameters(
                    proofs = CredentialRequestProofContainer(jwt = setOf(jwtProof.raw))
                )

                shouldThrow<OAuth2Exception> {
                    restrictedValidator.validateProofExtractSubjectPublicKeys(params)
                }.message shouldContain "unsupported key attestation alg"
            }

            test("reject jwt proof with unsupported algorithm") {
                it.issuer = OpenId4VciServer(
                    authorizationService = it.authorizationService,
                    issuer = IssuerAgent(
                        keyMaterial = EphemeralKeyWithoutCert(),
                        identifier = "https://issuer.example.com".toUri(),
                        randomSource = RandomSource.Default
                    ),
                    credentialSchemes = AttributeIndex.schemeSet,
                    proofValidator = ProofValidator(
                        requireKeyAttestation = false,
                        supportedAlgorithms = it.proofAlgorithms,
                    )
                )

                val requestOptions = RequestOptions(ConstantIndex.AtomicAttribute2023, PLAIN_JWT)
                val credentialFormat = OpenId4VciClient
                    .selectSupportedCredentialFormat(requestOptions, it.issuer.metadata)
                    .shouldNotBeNull()
                val scope = credentialFormat.scope.shouldNotBeNull()
                val token = it.getToken(scope)
                val clientNonce = it.issuer.nonceWithDpopNonce().getOrThrow().response.clientNonce

                val request = it.client.createCredential(
                    tokenResponse = token,
                    metadata = it.issuer.metadata,
                    credentialFormat = credentialFormat,
                    clientNonce = clientNonce
                ).getOrThrow().single().shouldBeInstanceOf<OpenId4VciClient.CredentialRequest.Plain>()

                val tamperedProof = request.request.proofs.shouldNotBeNull().jwt.shouldNotBeNull().single()
                    .withHeaderAlg(JwsAlgorithm.Signature.RS256)
                val tamperedRequest = request.request.copy(
                    proofs = request.request.proofs!!.copy(jwt = setOf(tamperedProof))
                )

                shouldThrow<OAuth2Exception> {
                    it.issuer.credential(
                        authorizationHeader = token.toHttpHeaderValue(),
                        params = OpenId4VciClient.CredentialRequest.Plain(tamperedRequest),
                        credentialDataProvider = DummyOAuth2IssuerCredentialDataProvider,
                    ).getOrThrow()
                }
            }

            // -----------------------------------------------------------------------------------------
            // selectProofJwtKeyBinding: both jwk and kid set → IllegalArgumentException
            // -----------------------------------------------------------------------------------------
            test("throw when both jwk and kid are set in selectProofJwtKeyBinding") {
                val conflictingClient = OpenId4VciClient(
                    proofCreators = listOf(
                        JwtProofCreator(
                            keyMaterial = it.clientKeyMaterial,
                            clientId = "https://wallet.a-sit.plus/app",
                            selectProofJwtKeyBinding = { key ->
                                Pair(key.jsonWebKey, "did:example:123#key-1") // both non-null → conflict
                            },
                        )
                    )
                )

                val requestOptions = RequestOptions(ConstantIndex.AtomicAttribute2023, PLAIN_JWT)
                val credentialFormat = OpenId4VciClient
                    .selectSupportedCredentialFormat(requestOptions, it.issuer.metadata)
                    .shouldNotBeNull()

                shouldThrow<IllegalArgumentException> {
                    conflictingClient.createCredentialProof(
                        metadata = it.issuer.metadata,
                        credentialFormat = credentialFormat,
                        clientNonce = "nonce-abc",
                    )
                }
            }

            // -----------------------------------------------------------------------------------------
            // selectProofJwtKeyBinding: neither jwk nor kid set → IllegalArgumentException
            // -----------------------------------------------------------------------------------------
            test("throw when neither jwk nor kid is set in selectProofJwtKeyBinding") {
                val emptyBindingClient = OpenId4VciClient(
                    proofCreators = listOf(
                        JwtProofCreator(
                            keyMaterial = it.clientKeyMaterial,
                            clientId = "https://wallet.a-sit.plus/app",
                            selectProofJwtKeyBinding = { _ ->
                                Pair(null, null) // neither set → missing binding
                            },
                        )
                    )
                )

                val requestOptions = RequestOptions(ConstantIndex.AtomicAttribute2023, PLAIN_JWT)
                val credentialFormat = OpenId4VciClient
                    .selectSupportedCredentialFormat(requestOptions, it.issuer.metadata)
                        .shouldNotBeNull()

                shouldThrow<IllegalArgumentException> {
                    emptyBindingClient.createCredentialProof(
                        metadata = it.issuer.metadata,
                        credentialFormat = credentialFormat,
                        clientNonce = "nonce-abc",
                    )
                }
            }

            // -----------------------------------------------------------------------------------------
            // selectProofJwtKeyBinding: kid-only (DID URL) path → proof must be created without error
            // -----------------------------------------------------------------------------------------
            test("create proof using kid (DID URL) key binding method") {
                val didKeyMaterial = it.clientKeyMaterial
                val didUrl = "did:example:holder#key-1"

                val kidOnlyClient = OpenId4VciClient(
                    proofCreators = listOf(
                        JwtProofCreator(
                            keyMaterial = didKeyMaterial,
                            clientId = "https://wallet.a-sit.plus/app",
                            selectProofJwtKeyBinding = { _ ->
                                Pair(null, didUrl) // kid only
                            },
                        )
                    )
                )

                // No key attestation required on the issuer side for this sub-test
                it.issuer = OpenId4VciServer(
                    authorizationService = it.authorizationService,
                    issuer = IssuerAgent(
                        keyMaterial = EphemeralKeyWithoutCert(),
                        identifier = "https://issuer.example.com".toUri(),
                        randomSource = RandomSource.Default
                    ),
                    credentialSchemes = AttributeIndex.schemeSet,
                    proofValidator = ProofValidator(
                        requireKeyAttestation = false,
                        supportedAlgorithms = it.proofAlgorithms,
                    ),
                )

                val requestOptions = RequestOptions(ConstantIndex.AtomicAttribute2023, PLAIN_JWT)
                val credentialFormat = OpenId4VciClient
                    .selectSupportedCredentialFormat(requestOptions, it.issuer.metadata)
                    .shouldNotBeNull()

                val proof = shouldNotThrowAny {
                    kidOnlyClient.createCredentialProof(
                        metadata = it.issuer.metadata,
                        credentialFormat = credentialFormat,
                        clientNonce = it.issuer.nonceWithDpopNonce().getOrThrow().response.clientNonce,
                    )?.proofs
                }.shouldNotBeNull()

                // The resulting JWT set must be non-empty
                proof.jwt.shouldNotBeNull().shouldNotBeEmpty()
            }
        }
    }
}

private suspend fun OpenId4VciClient.loadTestKeyAttestation(
    input: KeyAttestationInput,
) = catching {
    val walletProviderKeyMaterial = EphemeralKeyWithoutCert()
    val clientKeyMaterial = EphemeralKeyWithoutCert()
    SignJwt<JwtPayloadKeyAttestation>(walletProviderKeyMaterial, JwsHeaderCertOrJwk())(
        type = OpenIdConstants.KEY_ATTESTATION_JWT_TYPE,
        payload = JwtPayloadKeyAttestation(
            issuedAt = System.now(),
            expiration = System.now() + 1.days,
            attestedKeys = setOf(clientKeyMaterial.jsonWebKey),
            nonce = input.clientNonce,
            keyStorage = setOf("iso_18045_high"),
            userAuthentication = setOf("iso_18045_high"),
            certification = "https://example.org/certification/wscd",
            keyStorageStatus = KeyStorageStatus(
                status = buildJsonObject {
                    putJsonObject("status_list") {
                        put("idx", 7)
                        put("uri", "https://example.org/status/key-storage")
                    }
                },
                expiration = System.now() + 31.days,
            ),
        ),
        serializer = JwtPayloadKeyAttestation.serializer(),
    ).getOrThrow()
}

/** Index of the key storage status of the attestations built here, see [buildValidKeyAttestation]. */
private const val KEY_STORAGE_STATUS_INDEX = 7

/** Status list token for [statusListUrl], with only [revokedIndex] set to [TokenStatus.Invalid]. */
private suspend fun buildStatusListToken(
    statusListUrl: UniformResourceIdentifier,
    revokedIndex: Int,
) = StatusListJwt(
    value = SignJwt<StatusListTokenPayload>(EphemeralKeyWithoutCert(), JwsHeaderCertOrJwk())(
        type = MediaTypes.STATUSLIST_JWT,
        payload = StatusListTokenPayload(
            subject = statusListUrl,
            issuedAt = System.now(),
            revocationList = StatusListView.fromTokenStatuses(
                tokenStatuses = List(revokedIndex + 1) {
                    if (it == revokedIndex) TokenStatus.Invalid else TokenStatus.Valid
                },
                statusBitSize = TokenStatusBitSize.ONE,
            ).toStatusList(DefaultZlibService(), null),
        ),
        serializer = StatusListTokenPayload.serializer(),
    ).getOrThrow(),
    resolvedAt = System.now(),
)

/** Trusts key attestations of [walletProvider], resolving their status with [statusListTokenResolver]. */
private fun trusting(
    walletProvider: TestCertificateAuthority,
    statusListTokenResolver: StatusListTokenResolver? = null,
) = KeyAttestationValidator(
    walletProviderAnchors = { setOf(walletProvider.certificate) },
    statusValidator = StatusValidator(statusListTokenResolver),
)

/** The default `publicContext` of [ProofValidator], i.e. the audience of proofs. */
private const val PUBLIC_CONTEXT = "https://wallet.a-sit.at/credential-issuer"

private val strictPolicy = ValidationPolicy(
    trust = TrustPolicy.RequireAuthorizedSigner,
    status = StatusPolicy.Skip,
    timeLeeway = 5.minutes,
    requireTimeliness = true,
)

/** A `jwt` proof of the credential issuer of [ProofValidator] by default, with the embedded [keyAttestation]. */
private suspend fun KeyMaterial.jwtProof(nonce: String, keyAttestation: JwsCompact.Raw) = CredentialRequestParameters(
    proofs = CredentialRequestProofContainer(
        jwt = setOf(
            SignJwtExt<JwsHeaderOpenId4VciProof, JwtPayloadOpenId4VciProof>(
                this,
                JwsHeaderJwk(),
                JwsHeaderOpenId4VciProof,
            )(
                OpenIdConstants.PROOF_JWT_TYPE,
                JwtPayloadOpenId4VciProof(audience = listOf(PUBLIC_CONTEXT), issuedAt = System.now(), nonce = nonce),
                JwtPayloadOpenId4VciProof.serializer(),
                JwsHeaderModifierFun { header -> header.copy(keyAttestation = keyAttestation) },
            ).getOrThrow().raw
        )
    )
)

private suspend fun buildValidKeyAttestation(
    signerKeyMaterial: KeyMaterial,
    attestedKey: KeyMaterial,
    nonce: String,
    alter: JwtPayloadKeyAttestation.() -> JwtPayloadKeyAttestation = { this },
) = SignJwt<JwtPayloadKeyAttestation>(signerKeyMaterial, JwsHeaderCertOrJwk())(
    type = OpenIdConstants.KEY_ATTESTATION_JWT_TYPE,
    payload = JwtPayloadKeyAttestation(
        issuedAt = System.now(),
        expiration = System.now() + 1.days,
        attestedKeys = setOf(attestedKey.jsonWebKey),
        nonce = nonce,
        keyStorage = setOf("iso_18045_high"),
        userAuthentication = setOf("iso_18045_high"),
        certification = "https://example.org/certification/wscd",
        keyStorageStatus = KeyStorageStatus(
            status = buildJsonObject {
                putJsonObject("status_list") {
                    put("idx", KEY_STORAGE_STATUS_INDEX)
                    put("uri", "https://example.org/status/key-storage")
                }
            },
            expiration = System.now() + 31.days,
        ),
    ).alter(),
    serializer = JwtPayloadKeyAttestation.serializer(),
).getOrThrow()

/**
 * Replaces the `alg` in the protected header, keeping the payload, with an empty signature. Decodes the header as
 * [JwsHeaderOpenId4VciProof], so a `key_attestation` of a JWT proof is kept.
 */
private fun JwsCompact.Raw.withHeaderAlg(alg: JwsAlgorithm.Signature): JwsCompact.Raw = JwsCompact.Raw(
    listOf(
        joseCompliantSerializer.encodeToString(
            JwsHeaderOpenId4VciProof.serializer(),
            decodeProtectedHeader<JwsHeaderOpenId4VciProof>().copy(algorithm = alg),
        ).encodeToByteArray(),
        plainPayload,
        byteArrayOf(),
    ).joinToString(".") { it.encodeToString(Base64UrlStrict) }
)
