package at.asitplus.wallet.lib.agent

import at.asitplus.catching
import at.asitplus.data.NonEmptyList.Companion.toNonEmptyList
import at.asitplus.iso.sha256
import at.asitplus.openid.CredentialFormatEnum
import at.asitplus.openid.dcql.DCQLClaimsPathPointer
import at.asitplus.openid.dcql.DCQLClaimsQueryList
import at.asitplus.openid.dcql.DCQLCredentialQueryIdentifier
import at.asitplus.openid.dcql.DCQLCredentialQueryList
import at.asitplus.openid.dcql.DCQLJsonClaimsQuery
import at.asitplus.openid.dcql.DCQLQuery
import at.asitplus.openid.dcql.DCQLSdJwtCredentialMetadataAndValidityConstraints
import at.asitplus.openid.dcql.DCQLSdJwtCredentialQuery
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.data.ConstantIndex
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_DATE_OF_BIRTH
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_GIVEN_NAME
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.SD_JWT
import at.asitplus.wallet.lib.data.CredentialPresentationRequest
import at.asitplus.wallet.lib.data.KeyBindingJws
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.StatusListInfo
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.primitives.TokenStatus
import at.asitplus.wallet.lib.data.rfc3986.toUri
import at.asitplus.wallet.lib.extensions.sdHashInput
import at.asitplus.wallet.lib.jws.JwsContentTypeConstants
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import at.asitplus.wallet.lib.jws.JwsKeyReference
import at.asitplus.wallet.lib.jws.SdJwtSigned
import at.asitplus.wallet.lib.jws.SignJwt
import at.asitplus.wallet.lib.jws.SignJwtFun
import at.asitplus.wallet.lib.validation.CheckOutcome
import at.asitplus.wallet.lib.validation.PresentationChecks
import at.asitplus.wallet.lib.validation.ValidatedPresentation
import com.benasher44.uuid.uuid4
import io.kotest.matchers.collections.shouldBeSingleton
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.jsonPrimitive
import kotlin.time.Clock


val AgentSdJwtTest by matrixSuite {

    for (format in StatusListTokenFormat.entries) "status list token as $format" - {
        fixture {
            runBlocking {
                val issuerCredentialStore = InMemoryIssuerCredentialStore()
                val holderCredentialStore = InMemorySubjectCredentialStore()
                val issuer = IssuerAgent(
                    keyMaterial = EphemeralKeyWithoutCert(),
                    issuerCredentialStore = issuerCredentialStore,
                    identifier = "https://issuer.example.com/".toUri(),
                    randomSource = RandomSource.Default
                )
                val holderKeyMaterial = EphemeralKeyWithSelfSignedCert()
                val statusListIssuer = StatusListAgent(
                    keyMaterial = EphemeralKeyWithSelfSignedCert(),
                    issuerCredentialStore = issuerCredentialStore,
                )
                val holder = HolderAgent(
                    holderKeyResolver = HolderKeyResolver.single(holderKeyMaterial),
                    subjectCredentialStore = holderCredentialStore,
                ).also {
                    it.storeForTest(
                        issuer.issueCredential(
                            DummyCredentialDataProvider.getCredential(
                                holderKeyMaterial.publicKey,
                                ConstantIndex.AtomicAttribute2023,
                                SD_JWT,
                            ).getOrThrow().shouldBeInstanceOf<CredentialToBeIssued.VcSd>()
                                .copy(sdAlgorithm = Digest.SHA256)
                        ).getOrThrow().toStoreCredentialInput(),
                        holderKeyMaterial,
                    ).getOrThrow()
                }
                object {
                    val holder = holder
                    val holderCredentialStore = holderCredentialStore
                    val holderKeyMaterial = holderKeyMaterial
                    val statusListIssuer = statusListIssuer
                    val validator = statusCheckingValidator(statusListIssuer, format)
                    val verifierId = "urn:${uuid4()}"
                    val verifier = NonceChallengeVerifier(verifierId = verifierId)

                    suspend fun validate(
                        presentation: CreatePresentationResult,
                        request: PresentationRequestParameters,
                    ) =
                        validator.validatePresentation(
                            presentation = presentation,
                            context = verifier.consumeChallenge(request.nonce).context(audience = verifierId),
                            policy = statusCheckingPolicy,
                        ).shouldBeSingleton().first()
                }
            }
        } - {

            "keyBindingJws contains more JWK attributes, still verifies" {
                val request = it.verifier.createPresentationRequest()
                val credential = it.holderCredentialStore.getCredentials().getOrThrow()
                    .filterIsInstance<SubjectCredentialStore.StoreEntry.SdJwt>().first()
                val sdJwt = createSdJwtPresentation(
                    signKeyBindingJws = SignJwt(it.holderKeyMaterial, {
                        JwsKeyReference.KeyId("definitely not matching")
                    }),
                    audienceId = request.audience,
                    challenge = request.nonce,
                    validSdJwtCredential = credential,
                    claimName = CLAIM_GIVEN_NAME
                )
                it.validate(sdJwt, request).apply {
                    observedStatus shouldBe TokenStatus.Valid
                    acceptedOrThrow().shouldBeInstanceOf<ValidatedPresentation.SdJwt>()
                        .credential.decoded.reconstructedJsonObject.keys shouldContain CLAIM_GIVEN_NAME
                }
            }

            "dcql: simple walk-through success" {
                val request = it.verifier.createPresentationRequest()
                val presentationParameters = it.holder.createDefaultPresentation(
                    request = request,
                    credentialPresentationRequest = CredentialPresentationRequest.DCQLRequest(
                        buildDCQLQuery(
                            DCQLJsonClaimsQuery(
                                path = DCQLClaimsPathPointer(CLAIM_GIVEN_NAME),
                            ),
                            DCQLJsonClaimsQuery(
                                path = DCQLClaimsPathPointer(CLAIM_DATE_OF_BIRTH),
                            ),
                        )
                    )
                ).getOrThrow() as PresentationResponseParameters.DCQLParameters

                val vp = presentationParameters.verifiablePresentations.values.flatten().firstOrNull()
                    .shouldBeInstanceOf<CreatePresentationResult.SdJwt>()

                it.validate(vp, request).apply {
                    observedStatus shouldBe TokenStatus.Valid
                    acceptedOrThrow().shouldBeInstanceOf<ValidatedPresentation.SdJwt>().credential.apply {
                        decoded.reconstructedJsonObject[CLAIM_GIVEN_NAME]?.jsonPrimitive?.content shouldBe "Susanne"
                        decoded.reconstructedJsonObject[CLAIM_DATE_OF_BIRTH]?.jsonPrimitive?.content shouldBe
                                "1990-01-01"
                    }
                }
            }

            "dcql: wrong key binding jwt" {
                val request = it.verifier.createPresentationRequest()
                val presentationParameters = it.holder.createDefaultPresentation(
                    request = request,
                    credentialPresentationRequest = CredentialPresentationRequest.DCQLRequest(
                        buildDCQLQuery(
                            DCQLJsonClaimsQuery(
                                path = DCQLClaimsPathPointer(CLAIM_GIVEN_NAME),
                            )
                        ),
                    ),
                ).getOrThrow() as PresentationResponseParameters.DCQLParameters

                val vp = presentationParameters.verifiablePresentations.values.flatten().firstOrNull()
                    .shouldBeInstanceOf<CreatePresentationResult.SdJwt>()
                // replace key binding of original vp.sdJwt (i.e. the part after the last `~`)
                val freshKbJwt = createFreshSdJwtKeyBinding(request.nonce, request.audience)
                val malformedVpSdJwt = vp.serialized.replaceAfterLast("~", freshKbJwt.substringAfterLast("~"))

                val malformedVp = CreatePresentationResult.SdJwt(
                    malformedVpSdJwt,
                    SdJwtSigned.parseCatching(malformedVpSdJwt).getOrThrow(),
                )
                it.validate(malformedVp, request).apply {
                    presentation.shouldBeNull()
                    report.checks.shouldBeInstanceOf<PresentationChecks>()
                        .signature.shouldBeInstanceOf<CheckOutcome.Failed>()
                }
            }

            "dcql: wrong challenge in key binding jwt" {
                val request = it.verifier.createPresentationRequest()
                val malformedChallenge = request.nonce.reversed()
                val presentationParameters = it.holder.createDefaultPresentation(
                    request = PresentationRequestParameters(
                        nonce = malformedChallenge,
                        audience = it.verifierId
                    ),
                    credentialPresentationRequest = CredentialPresentationRequest.DCQLRequest(
                        buildDCQLQuery(
                            DCQLJsonClaimsQuery(
                                path = DCQLClaimsPathPointer(CLAIM_GIVEN_NAME),
                            )
                        ),
                    )
                ).getOrThrow() as PresentationResponseParameters.DCQLParameters

                val vp = presentationParameters.verifiablePresentations.values.flatten().firstOrNull()
                    .shouldBeInstanceOf<CreatePresentationResult.SdJwt>()

                it.validate(vp, request).apply {
                    presentation.shouldBeNull()
                    report.checks.shouldBeInstanceOf<PresentationChecks>()
                        .challenge.shouldBeInstanceOf<CheckOutcome.Failed>()
                }
            }

            "dcql: revoked sd jwt" {
                val request = it.verifier.createPresentationRequest()
                val presentationParameters = it.holder.createDefaultPresentation(
                    request = request,
                    credentialPresentationRequest = CredentialPresentationRequest.DCQLRequest(
                        buildDCQLQuery(
                            DCQLJsonClaimsQuery(
                                path = DCQLClaimsPathPointer(CLAIM_GIVEN_NAME),
                            )
                        ),
                    )
                ).getOrThrow() as PresentationResponseParameters.DCQLParameters

                val vp = presentationParameters.verifiablePresentations.values.flatten().firstOrNull()
                    .shouldBeInstanceOf<CreatePresentationResult.SdJwt>()

                it.holderCredentialStore.getCredentials().getOrThrow()
                    .filterIsInstance<SubjectCredentialStore.StoreEntry.SdJwt>()
                    .forEach { storeEntry ->
                        it.statusListIssuer.revokeCredentialByIndex(
                            FixedTimePeriodProvider.timePeriod,
                            storeEntry.sdJwt.statusElement.shouldBeInstanceOf<StatusListInfo>().index,
                        ) shouldBe true
                    }
                it.validate(vp, request).apply {
                    presentation.shouldBeNull()
                    observedStatus shouldBe TokenStatus.Invalid
                }
            }
        }
    }
}

private fun buildDCQLQuery(vararg claimsQueries: DCQLJsonClaimsQuery) = DCQLQuery(
    credentials = DCQLCredentialQueryList(
        DCQLSdJwtCredentialQuery(
            id = DCQLCredentialQueryIdentifier(uuid4().toString()),
            format = CredentialFormatEnum.DC_SD_JWT,
            claims = DCQLClaimsQueryList(
                claimsQueries.toList().toNonEmptyList(),
            ),
            meta = DCQLSdJwtCredentialMetadataAndValidityConstraints(
                vctValues = listOf(ConstantIndex.AtomicAttribute2023.sdJwtType)
            )
        )
    )
)

suspend fun createFreshSdJwtKeyBinding(challenge: String, verifierId: String): String {
    val holderKeyMaterial = EphemeralKeyWithoutCert()
    val holder = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKeyMaterial))
    val issuer = IssuerAgent(
        keyMaterial = EphemeralKeyWithoutCert(),
        identifier = "https://issuer.example.com/".toUri(),
        randomSource = RandomSource.Default
    )
    DummyCredentialDataProvider.issueAndStoreSdJwt(holder, holderKeyMaterial, issuer)

    val presentationResult = holder.createDefaultPresentation(
        request = PresentationRequestParameters(nonce = challenge, audience = verifierId),
        credentialPresentationRequest = CredentialPresentationRequest.DCQLRequest(
            buildDCQLQuery(
                DCQLJsonClaimsQuery(
                    path = DCQLClaimsPathPointer(CLAIM_GIVEN_NAME),
                )
            )
        )
    ).getOrThrow().shouldBeInstanceOf<PresentationResponseParameters.DCQLParameters>()
    return (presentationResult.verifiablePresentations.values.first()
        .first() as CreatePresentationResult.SdJwt).serialized
}

private suspend fun createSdJwtPresentation(
    signKeyBindingJws: SignJwtFun<JwsHeaderRfc7515, KeyBindingJws>,
    audienceId: String,
    challenge: String,
    validSdJwtCredential: SubjectCredentialStore.StoreEntry.SdJwt,
    claimName: String,
): CreatePresentationResult.SdJwt {
    val filteredDisclosures = validSdJwtCredential.disclosures
        .filter { it.value!!.claimName == claimName }.keys
    val issuerJwtPlusDisclosures = SdJwtSigned.sdHashInput(validSdJwtCredential, filteredDisclosures)
    val keyBinding = createKeyBindingJws(signKeyBindingJws, audienceId, challenge, issuerJwtPlusDisclosures)
    val sdJwtSerialized = validSdJwtCredential.vcSerialized.substringBefore("~")
    val jwsFromIssuer = catching { JwsCompact.Raw(sdJwtSerialized) }.getOrElse {
        throw PresentationException(it)
    }
    val sdJwt = SdJwtSigned.presented(jwsFromIssuer, filteredDisclosures, keyBinding)
    return CreatePresentationResult.SdJwt(sdJwt.serialize(), sdJwt)
}

private suspend fun createKeyBindingJws(
    signKeyBindingJws: SignJwtFun<JwsHeaderRfc7515, KeyBindingJws>,
    audienceId: String,
    challenge: String,
    issuerJwtPlusDisclosures: String,
): JwsCompact<JwsHeaderRfc7515, KeyBindingJws> = signKeyBindingJws(
    JwsContentTypeConstants.KB_JWT,
    KeyBindingJws(
        issuedAt = Clock.System.now(),
        audience = audienceId,
        challenge = challenge,
        sdHash = issuerJwtPlusDisclosures.encodeToByteArray().sha256(),
    ),
    KeyBindingJws.serializer(),
).getOrElse {
    throw PresentationException(it)
}
