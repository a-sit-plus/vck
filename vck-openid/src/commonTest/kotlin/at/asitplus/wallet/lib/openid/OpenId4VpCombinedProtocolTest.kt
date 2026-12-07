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

import at.asitplus.data.NonEmptyList.Companion.nonEmptyListOf
import at.asitplus.data.NonEmptyList.Companion.toNonEmptyList
import at.asitplus.openid.dcql.DCQLClaimsPathPointer
import at.asitplus.openid.dcql.DCQLClaimsQueryList
import at.asitplus.openid.dcql.DCQLCredentialQueryIdentifier
import at.asitplus.openid.dcql.DCQLCredentialQueryList
import at.asitplus.openid.dcql.DCQLIsoMdocCredentialQuery
import at.asitplus.openid.dcql.DCQLIsoMdocZkCredentialQuery
import at.asitplus.openid.dcql.DCQLJsonClaimsQuery
import at.asitplus.openid.dcql.DCQLJwtVcCredentialQuery
import at.asitplus.openid.dcql.DCQLSdJwtCredentialQuery
import at.asitplus.openid.dcql.DCQLX509CredentialQuery
import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.eupid.EuPidDataElements
import at.asitplus.wallet.eupidsdjwt.EU_PID_SD_JWT_VCT
import at.asitplus.wallet.eupidsdjwt.EuPidSdJwtDataElements
import at.asitplus.wallet.lib.RequestOptionsCredential
import at.asitplus.wallet.lib.RequestedCredential
import at.asitplus.wallet.lib.agent.DCQLMatchingResult
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.HolderKeyResolver
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.agent.RandomSource
import at.asitplus.wallet.lib.agent.SubjectCredentialStore
import at.asitplus.wallet.lib.data.AtomicAttribute2023
import at.asitplus.wallet.lib.data.AttributeIndex
import at.asitplus.wallet.lib.data.ConstantIndex
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_DATE_OF_BIRTH
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.*
import at.asitplus.wallet.lib.data.CredentialPresentation
import at.asitplus.wallet.lib.data.CredentialPresentationRequest
import at.asitplus.wallet.lib.data.IsoMdocCredentialScheme
import at.asitplus.wallet.lib.data.JsonClaimReference
import at.asitplus.wallet.lib.data.SdJwtCredentialScheme
import at.asitplus.wallet.lib.data.VcDataModelConstants
import at.asitplus.wallet.lib.data.VcJwtCredentialScheme
import at.asitplus.wallet.lib.openid.DummyCredentialDataProvider.issueAndStoreIsoMdoc
import at.asitplus.wallet.lib.openid.DummyCredentialDataProvider.issueAndStorePlainJwt
import at.asitplus.wallet.lib.openid.DummyCredentialDataProvider.issueAndStoreSdJwt
import at.asitplus.wallet.lib.validation.CheckOutcome
import at.asitplus.wallet.lib.validation.ValidatedPresentation
import at.asitplus.wallet.mdl.MDL_DOCTYPE
import com.benasher44.uuid.uuid4
import io.kotest.assertions.AssertionErrorBuilder.Companion.fail
import io.kotest.assertions.throwables.shouldNotThrowAny
import io.kotest.matchers.collections.shouldBeSingleton
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.collections.shouldNotBeEmpty
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject

val OpenId4VpCombinedProtocolTest by matrixSuite {

    HolderKeyType.entries.asData(nameFn = { "$it" }) - { holderKeyType ->

        fixture {
            runBlocking {
                val mdlScheme = AttributeIndex.resolveIdentifier(MDL_DOCTYPE, ISO_MDOC)
                    .shouldBeInstanceOf<IsoMdocCredentialScheme>()
                val euPidSdJwtScheme = AttributeIndex.resolveIdentifier(EU_PID_SD_JWT_VCT, SD_JWT)
                    .shouldBeInstanceOf<SdJwtCredentialScheme>()
                val euPidScheme = AttributeIndex.resolveIdentifier("EuPid2023", PLAIN_JWT)
                    .shouldBeInstanceOf<VcJwtCredentialScheme>()
                val holderKey = holderKeyType.create()
                val verifierKey = EphemeralKeyWithoutCert()
                object {
                    val mdlScheme = mdlScheme
                    val euPidSdJwtScheme = euPidSdJwtScheme
                    val euPidScheme = euPidScheme
                    val holderKeyMaterial: KeyMaterial = holderKey
                    val verifierKeyMaterial: KeyMaterial = verifierKey
                    val clientId: String = "https://example.com/rp/${uuid4()}"
                    val holderAgent = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKeyMaterial))
                    val holderOid4vp: OpenId4VpHolder = OpenId4VpHolder(
                        holder = holderAgent,
                        randomSource = RandomSource.Default,
                    )
                    val verifierOid4vp: OpenId4VpVerifier = OpenId4VpVerifier(
                        keyMaterial = verifierKeyMaterial,
                        clientIdScheme = ClientIdScheme.RedirectUri(clientId),
                        supportedAlgorithms = holderKeyType.acceptedAlgorithms,
                        presentationPolicy = testPresentationPolicy,
                    )
                }
            }
        } - {
            test("plain jwt: if not available despite others with correct format or correct attribute, but not both") {
                issueAndStorePlainJwt(it.holderAgent, it.holderKeyMaterial, it.euPidScheme)
                issueAndStoreSdJwt(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)
                issueAndStoreIsoMdoc(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)

                val authnRequest = it.verifierOid4vp.createAuthnRequest(
                    requestOptions = OpenId4VpRequestOptions(
                        CredentialPresentationRequestBuilder(
                            RequestedCredential.VcJwt(ConstantIndex.AtomicAttribute2023)
                        ).toDCQLRequest()
                    ),
                    creationOptions = CreationOptions.Query("https://example.com")
                ).getOrThrow().url
                it.holderOid4vp.createAuthorizationResponse(authnRequest).getOrThrow()
                    .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()
                    .error.shouldNotBeNull()
            }

            test("plain jwt: if available despite others") {
                issueAndStorePlainJwt(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)
                issueAndStorePlainJwt(it.holderAgent, it.holderKeyMaterial, it.euPidScheme)
                issueAndStoreSdJwt(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)
                issueAndStoreIsoMdoc(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)


                val authnRequest = it.verifierOid4vp.createAuthnRequest(
                    requestOptions = OpenId4VpRequestOptions(
                        CredentialPresentationRequestBuilder(
                            RequestedCredential.VcJwt(ConstantIndex.AtomicAttribute2023)
                        ).toDCQLRequest()
                    ),
                    creationOptions = CreationOptions.Query("https://example.com")
                ).getOrThrow().url

                val authnResponse =
                    it.holderOid4vp.createAuthorizationResponse(authnRequest).getOrThrow()
                        .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()

                it.verifierOid4vp.validateAuthnResponse(authnResponse.url).getOrThrow()
                    .singleAcceptedPresentation()
                    .shouldBeInstanceOf<ValidatedPresentation.VpJwt>().credentials.shouldNotBeEmpty()
                    .map { it.credential }.forEach {
                        it.vc.credentialSubject.shouldBeInstanceOf<JsonElement>().also { credentialSubject ->
                            shouldNotThrowAny {
                                AtomicAttribute2023.fromJsonElement(credentialSubject)
                            }
                        }
                    }
            }

            test("plain jwt: requested attributes are claims paths into the root of the credential") {
                issueAndStorePlainJwt(it.holderAgent, it.holderKeyMaterial, it.euPidScheme)

                @Suppress("DEPRECATION") // the attribute paths of the deprecated RequestOptionsCredential
                val presentationRequest = CredentialPresentationRequestBuilder(
                    RequestOptionsCredential(
                        credentialScheme = it.euPidScheme,
                        representation = PLAIN_JWT,
                        attributePaths = setOf(
                            DCQLClaimsPathPointer(EuPidDataElements.FAMILY_NAME),
                            DCQLClaimsPathPointer(
                                VcDataModelConstants.CREDENTIAL_SUBJECT,
                                EuPidDataElements.GIVEN_NAME,
                            ),
                        ),
                    )
                ).toDCQLRequest().shouldNotBeNull()
                // OpenID4VP 1.0, B.1.2 and the request in B.1.3.1.4
                presentationRequest.dcqlQuery.credentials.shouldBeSingleton().first()
                    .shouldBeInstanceOf<DCQLJwtVcCredentialQuery>()
                    .claims.shouldNotBeNull().map { it.path } shouldBe listOf(
                    DCQLClaimsPathPointer(VcDataModelConstants.CREDENTIAL_SUBJECT, EuPidDataElements.FAMILY_NAME),
                    DCQLClaimsPathPointer(VcDataModelConstants.CREDENTIAL_SUBJECT, EuPidDataElements.GIVEN_NAME),
                )

                val authnRequest = it.verifierOid4vp.createAuthnRequest(
                    requestOptions = OpenId4VpRequestOptions(presentationRequest),
                    creationOptions = CreationOptions.Query("https://example.com")
                ).getOrThrow().url
                val authnResponse = it.holderOid4vp.createAuthorizationResponse(authnRequest).getOrThrow()
                    .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()

                it.verifierOid4vp.validateAuthnResponse(authnResponse.url).getOrThrow()
                    .singleAcceptedPresentation()
                    .shouldBeInstanceOf<ValidatedPresentation.VpJwt>().credentials.shouldNotBeEmpty()
            }

            test("plain jwt: claims paths relative to the credential subject do not match") {
                issueAndStorePlainJwt(it.holderAgent, it.holderKeyMaterial, it.euPidScheme)

                val presentationRequest = CredentialPresentationRequestBuilder(
                    RequestedCredential.VcJwt(it.euPidScheme)
                ).toDCQLRequest().let { request ->
                    CredentialPresentationRequest.DCQLRequest(
                        request.dcqlQuery.copy(
                            credentials = DCQLCredentialQueryList(
                                request.dcqlQuery.credentials.map { query ->
                                    (query as DCQLJwtVcCredentialQuery).copy(
                                        claims = DCQLClaimsQueryList(
                                            nonEmptyListOf(
                                                DCQLJsonClaimsQuery(
                                                    path = DCQLClaimsPathPointer(EuPidDataElements.FAMILY_NAME)
                                                )
                                            )
                                        )
                                    )
                                }.toNonEmptyList()
                            )
                        )
                    )
                }

                val authnRequest = it.verifierOid4vp.createAuthnRequest(
                    requestOptions = OpenId4VpRequestOptions(presentationRequest),
                    creationOptions = CreationOptions.Query("https://example.com")
                ).getOrThrow().url
                it.holderOid4vp.createAuthorizationResponse(authnRequest).getOrThrow()
                    .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()
                    .error.shouldNotBeNull()
            }

            test("plain jwt: send plain if no cryptographic holder binding") {
                issueAndStorePlainJwt(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)
                issueAndStorePlainJwt(it.holderAgent, it.holderKeyMaterial, it.mdlScheme)
                issueAndStoreSdJwt(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)
                issueAndStoreIsoMdoc(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)

                val requestOptions = OpenId4VpRequestOptions(
                    CredentialPresentationRequestBuilder(
                        RequestedCredential.VcJwt(ConstantIndex.AtomicAttribute2023)
                    ).toDCQLRequest().let {
                        CredentialPresentationRequest.DCQLRequest(
                            it.dcqlQuery.copy(
                                credentials = DCQLCredentialQueryList(
                                    it.dcqlQuery.credentials.map {
                                        it as DCQLJwtVcCredentialQuery
                                    }.map {
                                        it.copy(
                                            requireCryptographicHolderBinding = false
                                        )
                                    }.toNonEmptyList()
                                )
                            )
                        )
                    },
                )

                val authnRequest = it.verifierOid4vp.createAuthnRequest(
                    requestOptions = requestOptions,
                    creationOptions = CreationOptions.Query("https://example.com")
                ).getOrThrow().url

                val authnResponse = it.holderOid4vp.createAuthorizationResponse(authnRequest).getOrThrow()
                    .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()

                // accepted under testPresentationPolicy, which requires timeliness
                it.verifierOid4vp.validateAuthnResponse(authnResponse.url).getOrThrow()
                    .singleAcceptedPresentation()
                    .shouldBeInstanceOf<ValidatedPresentation.VcJwt>()
                    .credential.credential.vc.credentialSubject.shouldBeInstanceOf<JsonObject>()
            }

            test(
                "sd-jwt dcql: if not available despite others with correct format or correct attribute, but not both"
            ) {
                issueAndStorePlainJwt(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)
                issueAndStoreSdJwt(it.holderAgent, it.holderKeyMaterial, it.euPidSdJwtScheme)
                issueAndStoreIsoMdoc(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)

                val authnRequest = it.verifierOid4vp.createAuthnRequest(
                    requestOptions = OpenId4VpRequestOptions(
                        CredentialPresentationRequestBuilder(
                            RequestedCredential.SdJwt(ConstantIndex.AtomicAttribute2023)
                        ).toDCQLRequest()
                    ),
                    creationOptions = CreationOptions.Query("https://example.com")
                ).getOrThrow().url

                it.holderOid4vp.createAuthorizationResponse(authnRequest).getOrThrow()
                    .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()
                    .error.shouldNotBeNull()
            }

            test("sd-jwt dcql: if available despite others with correct format or correct attribute, but not both") {
                issueAndStorePlainJwt(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)
                issueAndStoreSdJwt(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)
                issueAndStoreSdJwt(it.holderAgent, it.holderKeyMaterial, it.euPidSdJwtScheme)
                issueAndStoreIsoMdoc(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)

                val authnRequest = it.verifierOid4vp.createAuthnRequest(
                    requestOptions = OpenId4VpRequestOptions(
                        CredentialPresentationRequestBuilder(
                            RequestedCredential.SdJwt(ConstantIndex.AtomicAttribute2023)
                        ).toDCQLRequest()
                    ),
                    creationOptions = CreationOptions.Query("https://example.com")
                ).getOrThrow().url

                val authnResponse = it.holderOid4vp.createAuthorizationResponse(authnRequest).getOrThrow()
                    .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()

                it.verifierOid4vp.validateAuthnResponse(authnResponse.url).getOrThrow()
                    .singleAcceptedPresentation().sdJwtVc
                    .credential.verifiableCredentialType shouldBe ConstantIndex.AtomicAttribute2023.sdJwtType
            }

            "mdoc dcql: if not available despite others with correct format or correct attribute, but not both" {
                issueAndStorePlainJwt(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)
                issueAndStoreSdJwt(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)
                issueAndStoreIsoMdoc(it.holderAgent, it.holderKeyMaterial, it.mdlScheme)

                val authnRequest = it.verifierOid4vp.createAuthnRequest(
                    requestOptions = OpenId4VpRequestOptions(
                        CredentialPresentationRequestBuilder(
                            RequestedCredential.Mdoc(ConstantIndex.AtomicAttribute2023)
                        ).toDCQLRequest()
                    ),
                    creationOptions = CreationOptions.Query("https://example.com")
                ).getOrThrow().url

                it.holderOid4vp.createAuthorizationResponse(authnRequest).getOrThrow()
                    .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()
                    .error.shouldNotBeNull()
            }

            "mdoc dcql: if available despite others with correct format or correct attribute, but not both" {
                issueAndStorePlainJwt(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)
                issueAndStoreSdJwt(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)
                issueAndStoreIsoMdoc(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)
                issueAndStoreIsoMdoc(it.holderAgent, it.holderKeyMaterial, it.mdlScheme)

                val authnRequest = it.verifierOid4vp.createAuthnRequest(
                    requestOptions = OpenId4VpRequestOptions(
                        CredentialPresentationRequestBuilder(
                            RequestedCredential.Mdoc(ConstantIndex.AtomicAttribute2023)
                        ).toDCQLRequest()
                    ),
                    creationOptions = CreationOptions.Query("https://example.com")
                ).getOrThrow().url

                val authnResponse = it.holderOid4vp.createAuthorizationResponse(authnRequest).getOrThrow()
                    .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()

                it.verifierOid4vp.validateAuthnResponse(authnResponse.url).getOrThrow()
                    .submissionRequirements() shouldBe CheckOutcome.Passed
            }

            "mdoc dcql: presenting for incorrect query identifiers is invalid" {
                issueAndStorePlainJwt(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)
                issueAndStoreSdJwt(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)
                issueAndStoreIsoMdoc(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)
                issueAndStoreIsoMdoc(it.holderAgent, it.holderKeyMaterial, it.mdlScheme)

                val dcqlRequest = CredentialPresentationRequestBuilder(
                    RequestedCredential.Mdoc(ConstantIndex.AtomicAttribute2023)
                ).toDCQLRequest()

                val authnRequest = it.verifierOid4vp.createAuthnRequest(
                    requestOptions = OpenId4VpRequestOptions(dcqlRequest),
                    creationOptions = CreationOptions.Query("https://example.com")
                ).getOrThrow().url

                val preparationState =
                    it.holderOid4vp.prepareAuthorizationResponse(authnRequest).getOrThrow()

                val matchesWithBadQueryIdentifiers = it.holderAgent
                    .matchPresentationRequestAgainstCredentialStore(dcqlRequest).getOrThrow()
                    .shouldBeInstanceOf<DCQLMatchingResult<SubjectCredentialStore.StoreEntry>>()
                    .matchingResult.credentialQueryMatches.mapKeys {
                        DCQLCredentialQueryIdentifier(it.key.string + "1")
                    }

                val authnResponse = it.holderOid4vp.finalizeAuthorizationResponse(
                    preparationState = preparationState,
                    credentialPresentation = CredentialPresentation.DCQLPresentation(
                        presentationRequest = dcqlRequest,
                        credentialQuerySubmissions = matchesWithBadQueryIdentifiers
                    ),
                ).getOrThrow()
                    .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()

                // creation should fail because submission requirements are not satisfied
                authnResponse.error.shouldNotBeNull()
            }

            "mdoc dcql: presenting incorrect credentials yields invalid submission validation result" {
                issueAndStorePlainJwt(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)
                issueAndStoreSdJwt(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)
                issueAndStoreIsoMdoc(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)
                issueAndStoreIsoMdoc(it.holderAgent, it.holderKeyMaterial, it.mdlScheme)

                val dcqlRequest = CredentialPresentationRequestBuilder(
                    RequestedCredential.Mdoc(ConstantIndex.AtomicAttribute2023)
                ).toDCQLRequest()

                val authnRequest = it.verifierOid4vp.createAuthnRequest(
                    requestOptions = OpenId4VpRequestOptions(dcqlRequest),
                    creationOptions = CreationOptions.Query("https://example.com")
                ).getOrThrow().url

                val preparationState =
                    it.holderOid4vp.prepareAuthorizationResponse(authnRequest).getOrThrow()

                val otherDcqlQuery = CredentialPresentationRequestBuilder(
                    RequestedCredential.SdJwt(ConstantIndex.AtomicAttribute2023)
                ).toDCQLRequest().dcqlQuery

                val otherQueryWithOriginalIds = CredentialPresentationRequest.DCQLRequest(
                    dcqlRequest.dcqlQuery.copy(
                        credentials = DCQLCredentialQueryList(
                            dcqlRequest.dcqlQuery.credentials.zip(otherDcqlQuery.credentials) { good, bad ->
                                when (bad) {
                                    is DCQLIsoMdocCredentialQuery -> bad.copy(id = good.id)
                                    is DCQLIsoMdocZkCredentialQuery -> bad.copy(id = good.id)
                                    is DCQLJwtVcCredentialQuery -> bad.copy(id = good.id)
                                    is DCQLSdJwtCredentialQuery -> bad.copy(id = good.id)
                                    is DCQLX509CredentialQuery -> bad.copy(id = good.id)
                                }
                            }.toNonEmptyList()
                        )
                    )
                )

                val badMatches = it.holderAgent
                    .matchPresentationRequestAgainstCredentialStore(otherQueryWithOriginalIds).getOrThrow()
                    .shouldBeInstanceOf<DCQLMatchingResult<SubjectCredentialStore.StoreEntry>>()
                    .matchingResult.credentialQueryMatches

                badMatches.values.flatten().forEach {
                    it.credential.shouldBeInstanceOf<SubjectCredentialStore.StoreEntry.SdJwt>()
                }

                val authnResponse = it.holderOid4vp.finalizeAuthorizationResponse(
                    preparationState = preparationState,
                    credentialPresentation = CredentialPresentation.DCQLPresentation(
                        presentationRequest = dcqlRequest,
                        credentialQuerySubmissions = badMatches
                    ),
                ).getOrThrow()
                    .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()

                it.verifierOid4vp.validateAuthnResponse(authnResponse.url).getOrThrow()
                    .submissionRequirements().shouldBeInstanceOf<CheckOutcome.Failed>()
            }

            "mdoc dcql: presenting correct credentials yields valid submission validation result" {
                issueAndStorePlainJwt(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)
                issueAndStoreSdJwt(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)
                issueAndStoreIsoMdoc(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)
                issueAndStoreIsoMdoc(it.holderAgent, it.holderKeyMaterial, it.mdlScheme)

                val dcqlRequest = CredentialPresentationRequestBuilder(
                    RequestedCredential.Mdoc(ConstantIndex.AtomicAttribute2023)
                ).toDCQLRequest()

                val authnRequest = it.verifierOid4vp.createAuthnRequest(
                    requestOptions = OpenId4VpRequestOptions(dcqlRequest),
                    creationOptions = CreationOptions.Query("https://example.com")
                ).getOrThrow().url

                val preparationState = it.holderOid4vp.prepareAuthorizationResponse(authnRequest).getOrThrow()

                val goodMatches = it.holderAgent
                    .matchPresentationRequestAgainstCredentialStore(dcqlRequest).getOrThrow()
                    .shouldBeInstanceOf<DCQLMatchingResult<SubjectCredentialStore.StoreEntry>>()
                    .matchingResult.credentialQueryMatches

                val authnResponse = it.holderOid4vp.finalizeAuthorizationResponse(
                    preparationState = preparationState,
                    credentialPresentation = CredentialPresentation.DCQLPresentation(
                        presentationRequest = dcqlRequest,
                        credentialQuerySubmissions = goodMatches
                    ),
                ).getOrThrow()
                    .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()

                it.verifierOid4vp.validateAuthnResponse(authnResponse.url).getOrThrow()
                    .submissionRequirements() shouldBe CheckOutcome.Passed
            }

            "presentation of multiple credentials with different formats in one request/response" {
                issueAndStorePlainJwt(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)
                issueAndStoreIsoMdoc(it.holderAgent, it.holderKeyMaterial, it.mdlScheme)

                val authnRequest = it.verifierOid4vp.createAuthnRequest(
                    requestOptions = OpenId4VpRequestOptions(CredentialPresentationRequestBuilder(
                        RequestedCredential.VcJwt(ConstantIndex.AtomicAttribute2023),
                        RequestedCredential.Mdoc(it.mdlScheme)
                    ).toDCQLRequest(),),
                    creationOptions = CreationOptions.Query("https://example.com")
                ).getOrThrow().url

                val authnResponse = it.holderOid4vp.createAuthorizationResponse(authnRequest).getOrThrow()
                    .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()

                it.verifierOid4vp.validateAuthnResponse(authnResponse.url).getOrThrow()
                    .acceptedPresentations().values.shouldHaveSize(2)
            }

            "presentation of multiple SD-JWT credentials in one request/response" {
                issueAndStoreSdJwt(it.holderAgent, it.holderKeyMaterial, it.euPidSdJwtScheme)
                issueAndStoreSdJwt(it.holderAgent, it.holderKeyMaterial, ConstantIndex.AtomicAttribute2023)

                val requestOptions = OpenId4VpRequestOptions(
                    presentationRequest = CredentialPresentationRequestBuilder(
                        RequestedCredential.SdJwt(
                            ConstantIndex.AtomicAttribute2023,
                            JsonClaimReference(CLAIM_DATE_OF_BIRTH),
                        ),
                        RequestedCredential.SdJwt(
                            it.euPidSdJwtScheme,
                            JsonClaimReference(EuPidSdJwtDataElements.FAMILY_NAME),
                            JsonClaimReference(EuPidSdJwtDataElements.GIVEN_NAME),
                        ),
                    ).toDCQLRequest(),
                )

                val authnRequest = it.verifierOid4vp.createAuthnRequest(
                    requestOptions = requestOptions,
                    creationOptions = CreationOptions.Query("https://example.com")
                ).getOrThrow().url

                val authnResponse = it.holderOid4vp.createAuthorizationResponse(authnRequest).getOrThrow()
                    .shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()

                val groupedResult = it.verifierOid4vp.validateAuthnResponse(authnResponse.url).getOrThrow()
                    .acceptedPresentations().values.flatten().map { it.sdJwtVc }

                groupedResult.size shouldBe 2
                groupedResult.forEach { result ->
                    result.decoded.reconstructedJsonObject.entries.shouldNotBeEmpty()
                    when (result.credential.verifiableCredentialType) {
                        EU_PID_SD_JWT_VCT -> {
                            result.decoded.reconstructedJsonObject[EuPidSdJwtDataElements.FAMILY_NAME].shouldNotBeNull()
                            result.decoded.reconstructedJsonObject[EuPidSdJwtDataElements.GIVEN_NAME].shouldNotBeNull()
                        }

                        ConstantIndex.AtomicAttribute2023.sdJwtType -> {
                            result.decoded.reconstructedJsonObject[CLAIM_DATE_OF_BIRTH].shouldNotBeNull()
                        }

                        else -> {
                            fail("Unexpected SD-JWT type: ${result.credential.verifiableCredentialType}")
                        }
                    }
                }
            }
        }
    }
}


