package at.asitplus.wallet.lib.agent

import at.asitplus.csc.bindings.QesApprovalBinding
import at.asitplus.openid.OidcUserInfo
import at.asitplus.openid.OidcUserInfoExtended
import at.asitplus.openid.dcql.DCQLClaimsPathPointer
import at.asitplus.openid.dcql.DCQLClaimsQueryResult.JsonResult
import at.asitplus.openid.dcql.DCQLCredentialQueryMatchingResult.AllMandatoryClaimsMatchingResult
import at.asitplus.openid.dcql.DCQLCredentialQueryMatchingResult.ClaimsQueryResults
import at.asitplus.openid.dcql.DCQLSelectedClaim
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.io.Base64UrlStrict
import at.asitplus.signum.indispensable.io.ByteArrayBase64Serializer
import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.QesApprovalTestData.approvalJson
import at.asitplus.wallet.lib.agent.QesApprovalTestData.encodeTransactionData
import at.asitplus.wallet.lib.data.ConstantIndex
import at.asitplus.wallet.lib.data.rfc3986.toUri
import at.asitplus.wallet.lib.validation.CredentialValidator
import at.asitplus.wallet.lib.validation.PresentationContext
import com.benasher44.uuid.uuid4
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldBeSingleton
import io.kotest.matchers.maps.shouldHaveSize
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.matthewnelson.encoding.core.Decoder.Companion.decodeToByteArray
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes

val VerifiablePresentationFactorySdJwtTest by matrixSuite {

    fixture {
        runBlocking {
            val issuer = IssuerAgent(
                keyMaterial = EphemeralKeyWithSelfSignedCert(),
                identifier = "https://issuer.example.com/".toUri(),
                randomSource = RandomSource.Default,
            )
            val holderKeyMaterial = EphemeralKeyWithoutCert()
            val holder = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKeyMaterial))

            val sdJwtCredential = holder.storeForTest(
                issuer.issueCredential(
                    CredentialToBeIssued.VcSd(
                        claims = listOf(
                            ClaimToBeIssued("name", "Winston Smith"),
                            ClaimToBeIssued(
                                "birthplace",
                                listOf(
                                    ClaimToBeIssued("city", "Vienna"),
                                    ClaimToBeIssued("country", "Austria")
                                )
                            ),
                            ClaimToBeIssued(
                                "address",
                                listOf(
                                    ClaimToBeIssued("city", "London"),
                                    ClaimToBeIssued("country", "Oceania")
                                )
                            )
                        ),
                        expiration = Clock.System.now() + 5.minutes,
                        scheme = ConstantIndex.AtomicAttribute2023,
                        subjectPublicKey = holderKeyMaterial.publicKey,
                        userInfo = OidcUserInfoExtended.fromOidcUserInfo(OidcUserInfo("subject")).getOrThrow(),
                        sdAlgorithm = Digest.SHA384,
                    )
                ).getOrThrow().toStoreCredentialInput(),
                holderKeyMaterial,
            ).getOrThrow()

            object {
                val holder = holder
                val verifiablePresentationFactory =
                    VerifiablePresentationFactory(holderKeyResolver = HolderKeyResolver.single(holderKeyMaterial))
                val sdJwtCredential = sdJwtCredential
            }
        }
    } - {

        "disclosed SD-JWT contains only one disclosure for one plain disclosed attribute" {
            val disclosedAttributes = ClaimsQueryResults(
                listOf(
                    JsonResult(listOf(DCQLSelectedClaim(DCQLClaimsPathPointer("name"), JsonPrimitive("Winston Smith"))))
                )
            )
            val request = PresentationRequestParameters(
                nonce = uuid4().toString(),
                audience = "https://verifier.example.org",
            )
            it.verifiablePresentationFactory.createVerifiablePresentation(
                request = request,
                credential = it.sdJwtCredential,
                disclosedAttributes = disclosedAttributes,
            ).getOrThrow().shouldBeInstanceOf<CreatePresentationResult.SdJwt>().apply {
                sdJwt.keyBindingJws.shouldNotBeNull().payload.sdHash.size shouldBe 48
                CredentialValidator().validatePresentation(this, PresentationContext(request.nonce, request.audience))
                    .shouldBeSingleton().first().acceptedOrThrow()
                SdJwtDecoded(sdJwt).apply {
                    validDisclosures.shouldHaveSize(1)
                    reconstructedJsonObject.keys shouldBe setOf("name") + setOfDefaultSdJwtClaims
                }
            }
        }
        "disclosed SD-JWT contains only two disclosures for one disclosed nested attribute" {
            val disclosedAttributes = ClaimsQueryResults(
                listOf(
                    JsonResult(
                        listOf(DCQLSelectedClaim(DCQLClaimsPathPointer("address", "city"), JsonPrimitive("London")))
                    )
                )
            )
            it.verifiablePresentationFactory.createVerifiablePresentation(
                request = PresentationRequestParameters(
                    nonce = uuid4().toString(),
                    audience = "https://verifier.example.org",
                ),
                credential = it.sdJwtCredential,
                disclosedAttributes = disclosedAttributes,
            ).getOrThrow().shouldBeInstanceOf<CreatePresentationResult.SdJwt>().apply {
                SdJwtDecoded(sdJwt).apply {
                    // for "city" inside "address" and "address" itself, but not for "city" inside "birthplace"
                    validDisclosures.shouldHaveSize(2)
                    reconstructedJsonObject.apply {
                        keys shouldBe setOf("address") + setOfDefaultSdJwtClaims
                        get("address").shouldNotBeNull().let { address ->
                            address.jsonObject["city"].shouldNotBeNull().jsonPrimitive.content shouldBe "London"
                            address.jsonObject.containsKey("country") shouldBe false
                        }
                        containsKey("birthplace") shouldBe false
                    }
                }
            }
        }
        /**
         * CSC Data Model Bindings 1.0.0 section 7.2.1.2 hashes the original base64url transaction_data text;
         * ETSI TS 119 432 V1.3.1 B.6.3 instead hashes the decoded UTF-8 JSON bytes.
         * These tests verify the CSC input without JSON reserialization, using the request's hashAlgorithmOID.
         */
        "QES SD-JWT approval digest" - { fixture ->
            "direct SD-JWT approval creation permits omitted protocol-specific credential_ids" {
                val encoded = encodeTransactionData(approvalJson(Digest.SHA256.oid.toString(), credentialIds = null))
                val result = fixture.verifiablePresentationFactory.createVerifiablePresentation(
                    request = PresentationRequestParameters(
                        nonce = uuid4().toString(), audience = "https://verifier.example.org",
                        transactionData = listOf(JsonPrimitive(encoded)),
                    ),
                    credential = fixture.sdJwtCredential,
                    disclosedAttributes = AllMandatoryClaimsMatchingResult,
                ).getOrThrow().shouldBeInstanceOf<CreatePresentationResult.SdJwt>()
                result.sdJwt.keyBindingJws.shouldNotBeNull().payload.qesApproval.shouldNotBeNull()
                    .contentEquals(Digest.SHA256.digest(encoded.encodeToByteArray())) shouldBe true
            }

            listOf(Digest.SHA256, Digest.SHA384, Digest.SHA512).asData(
                nameFn = { digest -> "SD-JWT uses requested $digest over original base64url text" },
            ) test { digest ->
                val encodedTransactionData = encodeTransactionData(approvalJson(digest.oid.toString()))
                val request = PresentationRequestParameters(
                    nonce = uuid4().toString(),
                    audience = "https://verifier.example.org",
                    transactionData = listOf(JsonPrimitive(encodedTransactionData)),
                )

                val result = fixture.verifiablePresentationFactory.createVerifiablePresentation(
                    request = request,
                    credential = fixture.sdJwtCredential,
                    disclosedAttributes = AllMandatoryClaimsMatchingResult,
                ).getOrThrow().shouldBeInstanceOf<CreatePresentationResult.SdJwt>()

                val expectedDigest = digest.digest(encodedTransactionData.encodeToByteArray())
                val keyBinding = result.sdJwt.keyBindingJws.shouldNotBeNull()
                keyBinding.payload.qesApproval.shouldNotBeNull().contentEquals(expectedDigest) shouldBe true

                val payloadJson = keyBinding.toString().split('.')[1]
                    .decodeToByteArray(Base64UrlStrict).decodeToString()
                val encodedApproval = Json.parseToJsonElement(payloadJson).jsonObject
                    .getValue(QesApprovalBinding.SD_JWT_CLAIM).jsonPrimitive.content
                Json.decodeFromString(ByteArrayBase64Serializer, "\"$encodedApproval\"")
                    .contentEquals(expectedDigest) shouldBe true
            }

            "SD-JWT rejects an unsupported approval hash algorithm" {
                val unsupportedOid = "1.2.3.4"
                val encodedTransactionData = encodeTransactionData(approvalJson(unsupportedOid))
                val request = PresentationRequestParameters(
                    nonce = uuid4().toString(),
                    audience = "https://verifier.example.org",
                    transactionData = listOf(JsonPrimitive(encodedTransactionData)),
                )

                shouldThrow<PresentationException> {
                    fixture.verifiablePresentationFactory.createVerifiablePresentation(
                        request = request,
                        credential = fixture.sdJwtCredential,
                        disclosedAttributes = AllMandatoryClaimsMatchingResult,
                    ).getOrThrow()
                }.message shouldBe "Unsupported qesApproval hash algorithm $unsupportedOid"
            }
        }
    }
}

private val setOfDefaultSdJwtClaims = setOf("iss", "nbf", "exp", "cnf", "vct", "status", "sub", "iat")
