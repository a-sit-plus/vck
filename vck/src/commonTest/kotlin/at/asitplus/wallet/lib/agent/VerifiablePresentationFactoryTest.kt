package at.asitplus.wallet.lib.agent

import at.asitplus.csc.bindings.QesApprovalBinding
import at.asitplus.iso.SessionTranscript
import at.asitplus.openid.dcql.DCQLClaimsPathPointer
import at.asitplus.openid.dcql.DCQLClaimsQueryResult.IsoMdocResult
import at.asitplus.openid.dcql.DCQLClaimsQueryResult.JsonResult
import at.asitplus.openid.dcql.DCQLCredentialQueryMatchingResult.*
import at.asitplus.openid.dcql.DCQLIsoMdocZkSystemSpec
import at.asitplus.openid.dcql.DCQLIsoMdocZkSystemType
import at.asitplus.openid.dcql.DCQLSelectedClaim
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.io.Base64UrlStrict
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.DummyCredentialDataProvider.issueAndStoreIsoMdoc
import at.asitplus.wallet.lib.agent.DummyCredentialDataProvider.issueAndStoreSdJwt
import at.asitplus.wallet.lib.agent.QesApprovalTestData.approvalJson
import at.asitplus.wallet.lib.agent.QesApprovalTestData.encodeTransactionData
import at.asitplus.wallet.lib.data.ConstantIndex
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_DATE_OF_BIRTH
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_FAMILY_NAME
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_GIVEN_NAME
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_PORTRAIT
import at.asitplus.wallet.lib.data.SelectiveDisclosureItem
import at.asitplus.wallet.lib.data.SelectiveDisclosureItem.Companion.hashDisclosure
import at.asitplus.wallet.lib.data.VerifiableCredentialSdJwt
import at.asitplus.wallet.lib.data.rfc3986.toUri
import at.asitplus.wallet.lib.jws.ConfirmationClaim
import at.asitplus.wallet.lib.jws.JwsContentTypeConstants
import at.asitplus.wallet.lib.jws.JwsHeaderNone
import at.asitplus.wallet.lib.jws.SignJwt
import at.asitplus.wallet.lib.validation.issuance
import at.asitplus.wallet.lib.zk.iso.IsoMdocZkBackendRegistry
import at.asitplus.wallet.lib.zk.iso.IsoMdocZkEngine
import com.benasher44.uuid.uuid4
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.collections.shouldNotContain
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.matthewnelson.encoding.core.Decoder.Companion.decodeToByteArray
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.put
import kotlin.random.Random

val VerifiablePresentationFactoryTest by matrixSuite {

    fixture {
        runBlocking {
            val issuer = IssuerAgent(
                keyMaterial = EphemeralKeyWithSelfSignedCert(),
                identifier = "https://issuer.example.com/".toUri(),
                randomSource = RandomSource.Default,
            )
            val holderKeyMaterial = EphemeralKeyWithoutCert()
            val holder = HolderAgent(
                holderKeyResolver = HolderKeyResolver.single(holderKeyMaterial),
                verifiablePresentationFactory = VerifiablePresentationFactory(
                    holderKeyResolver = HolderKeyResolver.single(holderKeyMaterial),
                    // Ensure a clean ZK backend registry is being used for these tests.
                    // By default, IsoMdocZkEngine uses IsoMdocZkBackendRegistry.Default, which is a global singleton.
                    // In a test environment, this can lead to state leakage between tests if backends are registered.
                    mdocZkEngine = IsoMdocZkEngine(IsoMdocZkBackendRegistry()),
                ),
            )
            val sdJwtCredential = issueAndStoreSdJwt(holder, holderKeyMaterial, issuer)
            val isoCredential = issueAndStoreIsoMdoc(holder, holderKeyMaterial, issuer)
            val isoCredentialForApproval = issueAndStoreIsoMdoc(
                holder, holderKeyMaterial, issuer, keyAuthorizations = QesApprovalTestData.keyAuthorizations
            )
            object {
                val holder = holder
                val holderKeyMaterial = holderKeyMaterial
                val verifiablePresentationFactory =
                    VerifiablePresentationFactory(holderKeyResolver = HolderKeyResolver.single(holderKeyMaterial))
                val sdJwtCredential = sdJwtCredential
                val isoCredential = isoCredential
                val isoCredentialForApproval = isoCredentialForApproval
            }
        }
    } - {

        "sd-jwt createVerifiablePresentation discloses claims of foreign credentials with non-canonical disclosures" {
            // A foreign issuer may serialize disclosures with whitespace: digests are computed over
            // the exact bytes (RFC 9901, section 4.2.3), not over a re-serialization of the parsed item
            val salt = Random.nextBytes(16).encodeToString(Base64UrlStrict)
            val rawDisclosure = """["$salt", "family_name", "Musterfrau"]"""
                .encodeToByteArray().encodeToString(Base64UrlStrict)
            // Bound to the holder key, which signs the KB-JWT
            val cnf = ConfirmationClaim(jsonWebKey = it.holderKeyMaterial.jsonWebKey)
            val issuerSignedJws = SignJwt<JsonObject>(EphemeralKeyWithoutCert(), JwsHeaderNone())(
                JwsContentTypeConstants.SD_JWT,
                buildJsonObject {
                    put("vct", "https://example.com/credentials/unknown")
                    put("_sd", buildJsonArray { add(rawDisclosure.hashDisclosure()) })
                    put("_sd_alg", "sha-256")
                    put("cnf", joseCompliantSerializer.encodeToJsonElement(cnf))
                },
                JsonObject.serializer(),
            ).getOrThrow()

            val credential = SubjectCredentialStore.StoreEntry.SdJwt(
                vcSerialized = "${issuerSignedJws.raw}~$rawDisclosure~",
                sdJwt = VerifiableCredentialSdJwt(
                    verifiableCredentialType = "https://example.com/credentials/unknown",
                    confirmationClaim = cnf,
                ),
                disclosures = mapOf(
                    rawDisclosure to SelectiveDisclosureItem(
                        salt = salt.decodeToByteArray(Base64UrlStrict),
                        claimName = "family_name",
                        claimValue = JsonPrimitive("Musterfrau"),
                    )
                ),
                schemeIdentifier = "unknown"
            )

            it.verifiablePresentationFactory.createVerifiablePresentation(
                request = presentationRequest(),
                credential = credential,
                disclosedAttributes = ClaimsQueryResults(
                    listOf(
                        JsonResult(
                            listOf(DCQLSelectedClaim(DCQLClaimsPathPointer("family_name"), JsonPrimitive("Musterfrau")))
                        )
                    )
                ),
            ).getOrThrow().shouldBeInstanceOf<CreatePresentationResult.SdJwt>()
                .disclosedClaimNames() shouldContain "family_name"
        }

        "sd-jwt createVerifiablePresentation uses disclosedAttributes (dcql all claims)" {
            it.verifiablePresentationFactory.createVerifiablePresentation(
                request = presentationRequest(),
                credential = it.sdJwtCredential,
                disclosedAttributes = AllClaimsMatchingResult,
            ).getOrThrow().shouldBeInstanceOf<CreatePresentationResult.SdJwt>()
                .disclosedClaimNames().apply {
                    this shouldBe setOf(CLAIM_GIVEN_NAME, CLAIM_FAMILY_NAME, CLAIM_DATE_OF_BIRTH, CLAIM_PORTRAIT) +
                            setOfDefaultSdJwtClaims
                }
        }

        "sd-jwt createVerifiablePresentation uses disclosedAttributes (dcql mandatory claims)" {
            it.verifiablePresentationFactory.createVerifiablePresentation(
                request = presentationRequest(),
                credential = it.sdJwtCredential,
                disclosedAttributes = AllMandatoryClaimsMatchingResult,
            ).getOrThrow().shouldBeInstanceOf<CreatePresentationResult.SdJwt>()
                .disclosedClaimNames() shouldBe setOfDefaultSdJwtClaims
        }

        "sd-jwt createVerifiablePresentation uses disclosedAttributes (dcql query results)" {
            it.verifiablePresentationFactory.createVerifiablePresentation(
                request = presentationRequest(),
                credential = it.sdJwtCredential,
                disclosedAttributes = ClaimsQueryResults(
                    listOf(
                        JsonResult(
                            listOf(DCQLSelectedClaim(DCQLClaimsPathPointer(CLAIM_GIVEN_NAME), JsonPrimitive("x")))
                        ),
                        JsonResult(
                            listOf(DCQLSelectedClaim(DCQLClaimsPathPointer(CLAIM_DATE_OF_BIRTH), JsonPrimitive("y")))
                        ),
                    )
                ),
            ).getOrThrow().shouldBeInstanceOf<CreatePresentationResult.SdJwt>()
                .disclosedClaimNames().apply {
                    this shouldBe setOf(CLAIM_GIVEN_NAME, CLAIM_DATE_OF_BIRTH) + setOfDefaultSdJwtClaims
                }
        }

        "iso createVerifiablePresentation throws for unknown disclosedAttributes" {
            val namespace = ConstantIndex.AtomicAttribute2023.isoNamespace.shouldNotBeNull()

            shouldThrow<PresentationException> {
                it.verifiablePresentationFactory.createVerifiablePresentation(
                    request = presentationRequest(),
                    credential = it.isoCredential,
                    disclosedAttributes = ClaimsQueryResults(
                        listOf(IsoMdocResult(namespace, "unknown-attribute", "unknown"))
                    ),
                ).getOrThrow()
            }
        }

        "iso createVerifiablePresentation uses disclosedAttributes (dcql all claims)" {
            val namespace = ConstantIndex.AtomicAttribute2023.isoNamespace.shouldNotBeNull()
            it.verifiablePresentationFactory.createVerifiablePresentation(
                request = presentationRequest(),
                credential = it.isoCredential,
                disclosedAttributes = AllClaimsMatchingResult,
            ).getOrThrow().shouldBeInstanceOf<CreatePresentationResult.DeviceResponse>().apply {
                disclosedIsoClaimNames(namespace).apply {
                    this shouldBe setOf(CLAIM_GIVEN_NAME, CLAIM_FAMILY_NAME, CLAIM_DATE_OF_BIRTH, CLAIM_PORTRAIT)
                }
            }
        }

        "iso createVerifiablePresentation uses disclosedAttributes (dcql mandatory claims)" {
            val namespace = ConstantIndex.AtomicAttribute2023.isoNamespace.shouldNotBeNull()

            it.verifiablePresentationFactory.createVerifiablePresentation(
                request = presentationRequest(),
                credential = it.isoCredential,
                disclosedAttributes = AllMandatoryClaimsMatchingResult,
            ).getOrThrow().shouldBeInstanceOf<CreatePresentationResult.DeviceResponse>().apply {
                disclosedIsoClaimNames(namespace).shouldBeEmpty()
            }
        }

        "iso createVerifiablePresentation uses disclosedAttributes (dcql query results)" {
            val namespace = ConstantIndex.AtomicAttribute2023.isoNamespace.shouldNotBeNull()

            it.verifiablePresentationFactory.createVerifiablePresentation(
                request = presentationRequest(),
                credential = it.isoCredential,
                disclosedAttributes = ClaimsQueryResults(
                    listOf(
                        IsoMdocResult(namespace, CLAIM_GIVEN_NAME, "Susanne"),
                        IsoMdocResult(namespace, CLAIM_PORTRAIT, byteArrayOf(1)),
                    )
                ),
            ).getOrThrow().shouldBeInstanceOf<CreatePresentationResult.DeviceResponse>().apply {
                disclosedIsoClaimNames(namespace) shouldBe setOf(CLAIM_GIVEN_NAME, CLAIM_PORTRAIT)
            }
        }

        "iso createVerifiablePresentation leaves out empty documents and name spaces" {
            val result = it.verifiablePresentationFactory.createVerifiablePresentation(
                request = presentationRequest(),
                credential = it.isoCredential,
                disclosedAttributes = AllMandatoryClaimsMatchingResult,
            ).getOrThrow()

            result.shouldBeInstanceOf<CreatePresentationResult.DeviceResponse>().deviceResponse.apply {
                zkDocuments.shouldBeNull()
                documents.shouldNotBeNull().single().issuerSigned.namespaces.shouldBeNull()
            }
        }

        "iso createVerifiablePresentation returns a data element once, also if several claims queries select it" {
            val namespace = ConstantIndex.AtomicAttribute2023.isoNamespace.shouldNotBeNull()
            val disclosedAttributes = ClaimsQueryResults(
                listOf(
                    IsoMdocResult(namespace, CLAIM_GIVEN_NAME, "Susanne"),
                    IsoMdocResult(namespace, CLAIM_GIVEN_NAME, "Susanne"),
                )
            )

            val result = it.verifiablePresentationFactory.createVerifiablePresentation(
                request = presentationRequest(),
                credential = it.isoCredential,
                disclosedAttributes = disclosedAttributes,
            ).getOrThrow()

            result.shouldBeInstanceOf<CreatePresentationResult.DeviceResponse>().deviceResponse.documents
                .shouldNotBeNull().single().issuerSigned.namespaces.shouldNotBeNull().getValue(namespace).entries
                .map { item -> item.value.elementIdentifier } shouldBe listOf(CLAIM_GIVEN_NAME)
        }

        "iso createVerifiablePresentation uses disclosedAttributes (dcql query results) and ZKP request with plain fallback" {
            val namespace = ConstantIndex.AtomicAttribute2023.isoNamespace.shouldNotBeNull()

            it.verifiablePresentationFactory.createVerifiablePresentation(
                request = presentationRequest(),
                credential = it.isoCredential,
                disclosedAttributes = ClaimsQueryResults(
                    listOf(
                        IsoMdocResult(namespace, CLAIM_GIVEN_NAME, "Susanne"),
                        IsoMdocResult(namespace, CLAIM_PORTRAIT, byteArrayOf(1)),
                    )
                ),
                zkMetadata = invalidIsoZkMetaData(zkRequired = false)
            ).getOrThrow().shouldBeInstanceOf<CreatePresentationResult.DeviceResponse>().apply {
                disclosedIsoClaimNames(namespace) shouldBe setOf(CLAIM_GIVEN_NAME, CLAIM_PORTRAIT)
            }
        }

        /**
         * ETSI TS 119 432 V1.3.1 B.6.3 selects the digest algorithm from the request's hashAlgorithmOID;
         * CSC Data Model Bindings 1.0.0 section 7.2.1.1 instead requires fixed SHA-256 for mdoc approvals.
         * These tests verify the request-selected algorithm and hashing of the original decoded UTF-8 JSON bytes.
         */
        "QES mdoc approval digest" - { fixture ->
            "direct mdoc approval creation permits omitted protocol-specific credential_ids" {
                val raw = approvalJson(Digest.SHA256.oid.toString(), credentialIds = null)
                val result = fixture.verifiablePresentationFactory.createVerifiablePresentation(
                    request = presentationRequest().copy(
                        transactionData = listOf(
                            JsonPrimitive(
                                encodeTransactionData(raw)
                            )
                        ),
                    ),
                    credential = fixture.isoCredentialForApproval,
                    disclosedAttributes = AllMandatoryClaimsMatchingResult,
                ).getOrThrow()
                result.qesApprovalDigest().shouldNotBeNull()
                    .contentEquals(Digest.SHA256.digest(raw.encodeToByteArray())) shouldBe true
            }

            listOf(Digest.SHA256, Digest.SHA384, Digest.SHA512).asData(
                nameFn = { digest -> "mdoc uses requested $digest over original decoded UTF-8 JSON" },
            ) test { digest ->
                val rawApprovalJson = approvalJson(digest.oid.toString())
                val encodedTransactionData = encodeTransactionData(rawApprovalJson)
                val request = presentationRequest().copy(
                    transactionData = listOf(JsonPrimitive(encodedTransactionData)),
                )

                val result = fixture.verifiablePresentationFactory.createVerifiablePresentation(
                    request = request,
                    credential = fixture.isoCredentialForApproval,
                    disclosedAttributes = AllMandatoryClaimsMatchingResult,
                ).getOrThrow().shouldBeInstanceOf<CreatePresentationResult.DeviceResponse>()

                val deviceNamespaces =
                    result.deviceResponse.documents.shouldNotBeNull().single().deviceSigned.shouldNotBeNull()
                        .namespaces.value
                val approval = deviceNamespaces.entries[QesApprovalBinding.NAMESPACE]
                    ?.entries?.single { item -> item.key == QesApprovalBinding.DATA_ELEMENT_IDENTIFIER }
                    ?.value.shouldNotBeNull()
                (approval as ByteArray).contentEquals(digest.digest(rawApprovalJson.encodeToByteArray())) shouldBe true
            }

            "mdoc whose issuer does not authorize the device key to sign the approval is rejected" {
                val request = presentationRequest().copy(
                    transactionData = listOf(
                        JsonPrimitive(encodeTransactionData(approvalJson(Digest.SHA256.oid.toString())))
                    ),
                )

                val result = fixture.verifiablePresentationFactory.createVerifiablePresentation(
                    request = request,
                    credential = fixture.isoCredential,
                    disclosedAttributes = AllMandatoryClaimsMatchingResult,
                )

                result.exceptionOrNull().shouldBeInstanceOf<PresentationException>()
            }

            "mdoc rejects an unsupported approval hash algorithm" {
                val unsupportedOid = "1.2.3.4"
                val encodedTransactionData = encodeTransactionData(approvalJson(unsupportedOid))
                val request = presentationRequest().copy(
                    transactionData = listOf(JsonPrimitive(encodedTransactionData)),
                )

                shouldThrow<PresentationException> {
                    fixture.verifiablePresentationFactory.createVerifiablePresentation(
                        request = request,
                        credential = fixture.isoCredentialForApproval,
                        disclosedAttributes = AllMandatoryClaimsMatchingResult,
                    ).getOrThrow()
                }.message shouldBe "Unsupported qesApproval hash algorithm $unsupportedOid"
            }
        }

        "a non-key-bound mdoc is presented without device authentication, unless a ZK proof is required" - {
            listOf(true, false).asData(nameFn = { "zkRequired=$it" }) test { zkRequired ->
                val credential = SubjectCredentialStore.StoreEntry.Iso(
                    issuerSigned = issuance().issueNonKeyBoundMdoc(),
                    schemeIdentifier = ConstantIndex.AtomicAttribute2023.isoDocType,
                )
                val factory = VerifiablePresentationFactory(
                    holderKeyResolver = { error("No key is resolved for a credential without holder binding") },
                )

                val result = factory.createVerifiablePresentation(
                    request = presentationRequest(),
                    credential = credential,
                    disclosedAttributes = AllClaimsMatchingResult,
                    zkMetadata = invalidIsoZkMetaData(zkRequired = zkRequired),
                )

                if (zkRequired) result.exceptionOrNull().shouldBeInstanceOf<PresentationException>()
                else result.getOrThrow().shouldBeInstanceOf<CreatePresentationResult.DeviceResponse>()
                    .deviceResponse.documents.shouldNotBeNull().single().deviceSigned.shouldBeNull()
            }
        }

        "iso createVerifiablePresentation uses disclosedAttributes (dcql query results) an ZKP request without fallback" {
            val namespace = ConstantIndex.AtomicAttribute2023.isoNamespace.shouldNotBeNull()

            shouldThrow<PresentationException> {
                it.verifiablePresentationFactory.createVerifiablePresentation(
                    request = presentationRequest(),
                    credential = it.isoCredential,
                    disclosedAttributes = ClaimsQueryResults(
                        listOf(
                            IsoMdocResult(namespace, CLAIM_GIVEN_NAME, "Susanne"),
                            IsoMdocResult(namespace, CLAIM_PORTRAIT, byteArrayOf(1)),
                        )
                    ),
                    zkMetadata = invalidIsoZkMetaData(zkRequired = true)
                ).getOrThrow()
            }
        }

    }
}

// Simple Session Transcript (mostly empty)
private val simpleTranscriptCallback: () -> SessionTranscript = {
    SessionTranscript.Qr(
        deviceEngagementBytes = byteArrayOf(),
        eReaderKeyBytes = byteArrayOf(),
    )
}

private fun presentationRequest() = PresentationRequestParameters(
    nonce = uuid4().toString(),
    audience = "https://verifier.example.org",
    calcIsoSessionTranscript = simpleTranscriptCallback,
)

private suspend fun CreatePresentationResult.SdJwt.disclosedClaimNames(): Set<String> =
    SdJwtDecoded(sdJwt).reconstructedJsonObject.keys

private fun CreatePresentationResult.DeviceResponse.disclosedIsoClaimNames(namespace: String) =
    deviceResponse.documents.shouldNotBeNull().single()
        .issuerSigned.namespaces
        ?.get(namespace)
        ?.entries
        ?.map { it.value.elementIdentifier }
        ?.toSet()
        .orEmpty()

private val setOfDefaultSdJwtClaims = setOf("iss", "nbf", "exp", "cnf", "vct", "status", "sub", "iat")

private fun invalidIsoZkMetaData(zkRequired: Boolean) = ZkMetadata.IsoMdocZk(
    zkRequest = DCQLIsoMdocZkSystemType(
        zkRequired = zkRequired,
        systemSpecs = listOf(
            DCQLIsoMdocZkSystemSpec(
                id = "test-id-1",
                system = "non-existant-system",
                circuitHash = "asdf",
                numAttributes = 2,
                version = 12,
            ),
            DCQLIsoMdocZkSystemSpec(
                id = "test-id-2",
                system = "non-existant-system",
                circuitHash = "qwerty",
                numAttributes = 3,
                version = 12,
            )
        ),
    ).also { it.validate() }.toZkRequest()
)
