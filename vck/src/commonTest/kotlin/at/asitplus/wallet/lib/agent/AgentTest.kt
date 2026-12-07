package at.asitplus.wallet.lib.agent

/*
 * Software Name : VC-K
 * SPDX-FileCopyrightText: Copyright (c) A-SIT Plus GmbH
 * SPDX-License-Identifier: Apache-2.0
 *
 * Modifications: Added jwt_vc_json DCQL support for Orange implementation
 * SPDX-FileCopyrightText: Copyright (c) Orange Business
 *
 * This software is distributed under the Apache License 2.0,
 * see the "LICENSE" file for more details
 */

import at.asitplus.data.NonEmptyList.Companion.nonEmptyListOf
import at.asitplus.openid.CredentialFormatEnum
import at.asitplus.openid.dcql.DCQLCredentialQueryIdentifier
import at.asitplus.openid.dcql.DCQLCredentialQueryList
import at.asitplus.openid.dcql.DCQLJwtVcCredentialMetadataAndValidityConstraints
import at.asitplus.openid.dcql.DCQLJwtVcCredentialQuery
import at.asitplus.openid.dcql.DCQLQuery
import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.DummyCredentialDataProvider.issueAndStorePlainJwt
import at.asitplus.wallet.lib.agent.DummyCredentialDataProvider.issuePlainJwt
import at.asitplus.wallet.lib.data.ConstantIndex
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.PLAIN_JWT
import at.asitplus.wallet.lib.data.CredentialPresentationRequest
import at.asitplus.wallet.lib.data.VcDataModelConstants.VERIFIABLE_CREDENTIAL
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.StatusListInfo
import at.asitplus.wallet.lib.data.rfc3986.toUri
import at.asitplus.wallet.lib.validation.PresentationContext
import at.asitplus.wallet.lib.validation.ValidatedPresentation
import com.benasher44.uuid.uuid4
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldBeSingleton
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.runBlocking


val AgentTest by matrixSuite {

    for (format in StatusListTokenFormat.entries) "status list token as $format" - {
        fixture {
            object {
                val issuerCredentialStore = InMemoryIssuerCredentialStore()
                val holderCredentialStore = InMemorySubjectCredentialStore()

                val issuerIdentifier = "https://issuer.example.com/${uuid4()}"
                val issuer = IssuerAgent(
                    keyMaterial = runBlocking { EphemeralKeyWithoutCert() },
                    issuerCredentialStore = issuerCredentialStore,
                    identifier = issuerIdentifier.toUri(),
                    randomSource = RandomSource.Default
                )
                val statusListIssuer = StatusListAgent(
                    keyMaterial = runBlocking { EphemeralKeyWithSelfSignedCert() },
                    issuerCredentialStore = issuerCredentialStore,
                )
                val validator = statusCheckingValidator(statusListIssuer, format)
                val holderKeyMaterial = runBlocking { EphemeralKeyWithoutCert() }
                val verifierId = "urn:${uuid4()}"
                val holder = HolderAgent(
                    holderKeyResolver = HolderKeyResolver.single(holderKeyMaterial),
                    subjectCredentialStore = holderCredentialStore,
                )
                val challenge = uuid4().toString()
                val context = PresentationContext(challenge = challenge, audience = verifierId)
            }
        } - {
            test("getting credentials when there are no credentials stored") {
                val holderCredentials = it.holder.getCredentials()
                holderCredentials.shouldNotBeNull()
                holderCredentials.shouldBeEmpty()
            }

            test("getting credentials when they are valid") {
                val credentials = it.issuer.issueCredential(
                    DummyCredentialDataProvider.getCredential(
                        it.holderKeyMaterial.publicKey,
                        ConstantIndex.AtomicAttribute2023,
                        PLAIN_JWT,
                    ).getOrThrow()
                ).getOrThrow()
                    .shouldBeInstanceOf<Issuer.IssuedCredential.VcJwt>()

                it.holder.storeForTest(credentials.toStoreCredentialInput(), it.holderKeyMaterial).getOrThrow()
                    .shouldBeInstanceOf<SubjectCredentialStore.StoreEntry.Vc>()

                it.holderCredentialStore.getCredentials().getOrThrow().shouldHaveSize(1)
                it.holder.getCredentials()
                    .shouldNotBeNull()
                    .shouldHaveSize(1)
            }

            val singularDCQLRequest = DCQLQuery(
                credentials = DCQLCredentialQueryList(
                    DCQLJwtVcCredentialQuery(
                        id = DCQLCredentialQueryIdentifier(uuid4().toString()),
                        format = CredentialFormatEnum.JWT_VC,
                        meta = DCQLJwtVcCredentialMetadataAndValidityConstraints(
                            typeValues = nonEmptyListOf(
                                listOf(
                                    VERIFIABLE_CREDENTIAL,
                                    ConstantIndex.AtomicAttribute2023.vcType
                                )
                            )
                        ),
                    )
                ),
            )

            test("dcql: simple walk-through success") {
                issueAndStorePlainJwt(it.holder, it.holderKeyMaterial, it.issuer)

                it.holder.getCredentials()?.size shouldBe 1
                val presentationParameters = it.holder.createDefaultPresentation(
                    request = PresentationRequestParameters(
                        nonce = it.challenge,
                        audience = it.verifierId
                    ),
                    credentialPresentationRequest = CredentialPresentationRequest.DCQLRequest(
                        singularDCQLRequest
                    )
                ).getOrThrow() as PresentationResponseParameters.DCQLParameters
                val vp = presentationParameters.verifiablePresentations.values.flatten().first()
                    .shouldBeInstanceOf<CreatePresentationResult.VpJws>()
                it.validator.validatePresentation(vp, it.context, statusCheckingPolicy).shouldBeSingleton().first()
                    .acceptedOrThrow().shouldBeInstanceOf<ValidatedPresentation.VpJwt>()
            }

            test("dcql: wrong keyId in presentation leads to error") {
                issueAndStorePlainJwt(it.holder, it.holderKeyMaterial, it.issuer)

                val presentationParameters = it.holder.createDefaultPresentation(
                    request = PresentationRequestParameters(
                        nonce = it.challenge,
                        audience = it.issuerIdentifier,
                    ),
                    credentialPresentationRequest = CredentialPresentationRequest.DCQLRequest(
                        singularDCQLRequest
                    )
                ).getOrThrow() as PresentationResponseParameters.DCQLParameters
                val vp = presentationParameters.verifiablePresentations.values.flatten().first()
                    .shouldBeInstanceOf<CreatePresentationResult.VpJws>()
                it.validator.validatePresentation(vp, it.context, statusCheckingPolicy).shouldBeSingleton().first()
                    .presentation.shouldBeNull()
            }

            test("dcql: building presentation without necessary credentials") {
                it.holder.createDefaultPresentation(
                    request = PresentationRequestParameters(
                        nonce = it.challenge,
                        audience = "urn:${uuid4()}"
                    ),
                    credentialPresentationRequest = CredentialPresentationRequest.DCQLRequest(
                        singularDCQLRequest
                    ),
                ).getOrNull() as PresentationResponseParameters.DCQLParameters? shouldBe null
            }

            test("dcql: valid presentation is valid") {
                issueAndStorePlainJwt(it.holder, it.holderKeyMaterial, it.issuer)
                val presentationParameters = it.holder.createDefaultPresentation(
                    request = PresentationRequestParameters(
                        nonce = it.challenge,
                        audience = it.verifierId
                    ),
                    credentialPresentationRequest = CredentialPresentationRequest.DCQLRequest(
                        singularDCQLRequest
                    )
                ).getOrNull() as PresentationResponseParameters.DCQLParameters?
                presentationParameters.shouldNotBeNull()
                val vp = presentationParameters.verifiablePresentations.values.flatten().firstOrNull()
                    .shouldNotBeNull()
                    .shouldBeInstanceOf<CreatePresentationResult.VpJws>()

                it.validator.validatePresentation(vp, it.context, statusCheckingPolicy).shouldBeSingleton().first()
                    .acceptedOrThrow().shouldBeInstanceOf<ValidatedPresentation.VpJwt>()
                    .credentials shouldHaveSize 1
            }

            test("dcql: valid presentation is valid -- some other attributes revoked") {
                issueAndStorePlainJwt(it.holder, it.holderKeyMaterial, it.issuer)
                val presentationParameters = it.holder.createDefaultPresentation(
                    request = PresentationRequestParameters(
                        nonce = it.challenge,
                        audience = it.verifierId
                    ),
                    credentialPresentationRequest = CredentialPresentationRequest.DCQLRequest(
                        singularDCQLRequest
                    )
                ).getOrNull() as PresentationResponseParameters.DCQLParameters?
                presentationParameters.shouldNotBeNull()
                val vp = presentationParameters.verifiablePresentations.values.flatten().firstOrNull()
                    .shouldNotBeNull()
                    .shouldBeInstanceOf<CreatePresentationResult.VpJws>()

                val credentialToRevoke = issuePlainJwt(it.issuer, it.holderKeyMaterial)
                    .shouldBeInstanceOf<Issuer.IssuedCredential.VcJwt>()

                it.statusListIssuer.revokeCredentialByIndex(
                    FixedTimePeriodProvider.timePeriod,
                    credentialToRevoke.vc.credentialStatus.shouldBeInstanceOf<StatusListInfo>().index
                ) shouldBe true

                it.validator.validatePresentation(vp, it.context, statusCheckingPolicy).shouldBeSingleton().first()
                    .acceptedOrThrow().shouldBeInstanceOf<ValidatedPresentation.VpJwt>()
            }

            test("dcql: present raw vcjws when requiring no cryptographic holder binding") {
                issueAndStorePlainJwt(it.holder, it.holderKeyMaterial, it.issuer)
                val presentationParameters = it.holder.createDefaultPresentation(
                    request = PresentationRequestParameters(
                        nonce = it.challenge,
                        audience = it.verifierId
                    ),
                    credentialPresentationRequest = CredentialPresentationRequest.DCQLRequest(
                        dcqlQuery = DCQLQuery(
                            credentials = DCQLCredentialQueryList(
                                DCQLJwtVcCredentialQuery(
                                    id = DCQLCredentialQueryIdentifier(uuid4().toString()),
                                    format = CredentialFormatEnum.JWT_VC,
                                    meta = DCQLJwtVcCredentialMetadataAndValidityConstraints(
                                        typeValues = nonEmptyListOf(
                                            listOf(
                                                VERIFIABLE_CREDENTIAL,
                                                ConstantIndex.AtomicAttribute2023.vcType
                                            )
                                        )
                                    ),
                                    requireCryptographicHolderBinding = false,
                                )
                            ),
                        )
                    )
                ).getOrNull() as PresentationResponseParameters.DCQLParameters?
                presentationParameters.shouldNotBeNull()
                presentationParameters.verifiablePresentations.values.flatten().firstOrNull()
                    .shouldNotBeNull()
                    .shouldBeInstanceOf<CreatePresentationResult.VcJws>()
            }
        }
    }
}
