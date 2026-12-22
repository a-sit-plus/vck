package at.asitplus.wallet.lib.validation

import at.asitplus.iso.CoseHeaderMdoc
import at.asitplus.iso.DeviceAuth
import at.asitplus.iso.DeviceNameSpaces
import at.asitplus.iso.DeviceSigned
import at.asitplus.iso.DeviceSignedItem
import at.asitplus.iso.DeviceSignedItemList
import at.asitplus.iso.Document
import at.asitplus.iso.IssuerSigned
import at.asitplus.iso.KeyAuthorization
import at.asitplus.iso.SessionTranscript
import at.asitplus.openid.SupportedAlgorithmsContainerIso
import at.asitplus.openid.SupportedAlgorithmsContainerJwt
import at.asitplus.openid.SupportedAlgorithmsContainerSdJwt
import at.asitplus.openid.TransactionDataBase64Url
import at.asitplus.openid.VpFormatsSupported
import at.asitplus.openid.digest
import at.asitplus.signum.indispensable.agree.KeyAgreementPrivateValue
import at.asitplus.signum.indispensable.agree.KeyAgreementPublicValue
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseMacCreator
import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.kdf.HKDF
import at.asitplus.signum.indispensable.kdf.deriveKey
import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.signum.indispensable.sign.ECDSASigner
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.supreme.agree.Ephemeral
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.Issuer
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.agent.NonceChallengeVerifier
import at.asitplus.wallet.lib.cbor.SignCoseDetached
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation
import at.asitplus.wallet.lib.data.KeyBindingJws
import at.asitplus.wallet.lib.data.VerifiablePresentation
import at.asitplus.wallet.lib.data.VerifiablePresentationJws
import at.asitplus.wallet.lib.deviceAuthenticationBytes
import at.asitplus.wallet.lib.jws.JwsContentTypeConstants
import at.asitplus.wallet.lib.jws.JwsHeaderJwk
import at.asitplus.wallet.lib.jws.JwsHeaderNone
import at.asitplus.wallet.lib.jws.SignJwt
import at.asitplus.wallet.lib.sessionTranscriptBytes
import at.asitplus.wallet.lib.validation.CheckOutcome.Blocked
import at.asitplus.wallet.lib.validation.CheckOutcome.Failed
import at.asitplus.wallet.lib.validation.CheckOutcome.NotApplicable
import at.asitplus.wallet.lib.validation.CheckOutcome.Passed
import at.asitplus.wallet.lib.validation.ValidationDecision.ACCEPTED
import at.asitplus.wallet.lib.validation.ValidationDecision.REJECTED
import at.asitplus.wallet.mdl.MDL_DOCTYPE
import com.benasher44.uuid.uuid4
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonPrimitive
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

private const val CHALLENGE = "challenge-1"
private const val AUDIENCE = "x509_hash:verifier"

private fun presentationContext(
    requireHolderBinding: Boolean = true,
    transactionData: List<TransactionDataBase64Url>? = null,
    sessionTranscript: SessionTranscript? = null,
    acceptedAlgorithms: VpFormatsSupported? = null,
) = PresentationContext(
    CHALLENGE, AUDIENCE, sessionTranscript, transactionData, requireHolderBinding,
    acceptedAlgorithms = acceptedAlgorithms,
)

private val PresentationValidationResult.checks get() = report.checks.shouldBeInstanceOf<PresentationChecks>()

private suspend fun Issuance.validatePresentation(
    input: PresentationValidationInput,
    context: PresentationContext = presentationContext(),
    policy: ValidationPolicy = strictPolicy,
) = validator().validate(input, context, policy)

/** The issued SD-JWT with its first disclosure withheld, as the holder presents it. */
private suspend fun Issuance.presentedSdJwt(): String {
    val issued = (issue(CredentialRepresentation.SD_JWT) as Issuer.IssuedCredential.VcSdJwt).signedSdJwtVc
    return (listOf(issued.jws.toString()) + issued.rawDisclosures.drop(1)).joinToString("~", postfix = "~")
}

/** `sd_hash` with the hash function of the credential's `_sd_alg`, which the test issuer chooses at random. */
private suspend fun sdHashOf(sdJwt: String): ByteArray {
    val payload = JwsCompact.Raw(sdJwt.substringBefore("~")).getPayload<JsonObject>()
    return sdJwtDigest(payload["_sd_alg"]?.jsonPrimitive?.content).digest(sdJwt.encodeToByteArray())
}

private suspend fun keyBinding(
    sdJwt: String,
    signer: KeyMaterial,
    challenge: String = CHALLENGE,
    audience: String = AUDIENCE,
    issuedAt: Instant = Clock.System.now(),
    /** The `sd_hash` of [sdJwt] if `null`. */
    sdHash: ByteArray? = null,
    transactionDataHashes: List<ByteArray>? = null,
    type: String = JwsContentTypeConstants.KB_JWT,
): String = SignJwt<KeyBindingJws>(signer, JwsHeaderNone())(
    type,
    KeyBindingJws(
        issuedAt = issuedAt,
        audience = audience,
        challenge = challenge,
        sdHash = sdHash ?: sdHashOf(sdJwt),
        transactionDataHashes = transactionDataHashes,
    ),
    KeyBindingJws.serializer(),
).getOrThrow().toString()

private suspend fun Issuance.vpJwt(
    vcs: List<String>,
    signer: KeyMaterial = holderKey,
    issuer: String = signer.publicKey.didEncoded,
    challenge: String = CHALLENGE,
    audience: String = AUDIENCE,
    vp: VerifiablePresentation = VerifiablePresentation(vcs),
    jwtId: String = vp.id,
): String = SignJwt<VerifiablePresentationJws>(signer, JwsHeaderJwk())(
    null,
    VerifiablePresentationJws(vp, challenge, issuer, audience, jwtId),
    VerifiablePresentationJws.serializer(),
).getOrThrow().toString()

private suspend fun Issuance.vcJwt() =
    (issue(CredentialRepresentation.PLAIN_JWT) as Issuer.IssuedCredential.VcJwt).signedVcJws.toString()

private fun sessionTranscript() = SessionTranscript.Qr(Random.nextBytes(16), Random.nextBytes(16))

/**
 * A document of [issuerSigned], by default an mdoc issued with [keyAuthorizations], returning [deviceSigned], its
 * device signature over [signedTranscript], signed by [signer].
 */
private suspend fun Issuance.document(
    signedTranscript: SessionTranscript,
    signer: KeyMaterial = holderKey,
    docType: String = scheme.isoDocType,
    deviceSigned: DeviceNameSpaces = DeviceNameSpaces(emptyMap()),
    keyAuthorizations: KeyAuthorization? = null,
    /** An mdoc issued with [keyAuthorizations] if `null`. */
    issuerSigned: IssuerSigned? = null,
): Document {
    val issuerSigned = issuerSigned ?: issueMdoc(keyAuthorizations).issuerSigned
    val namespaces = ByteStringWrapper(deviceSigned)
    val unsigned = Document(docType, issuerSigned, DeviceSigned(namespaces, DeviceAuth()))
    val deviceSignature = SignCoseDetached<CoseHeaderMdoc, ByteArray>(signer, CoseHeaderMdoc)(
        null, unsigned.deviceAuthenticationBytes(signedTranscript), ByteArraySerializer()
    ).getOrThrow()
    return unsigned.copy(deviceSigned = DeviceSigned(namespaces, DeviceAuth(deviceSignature = deviceSignature)))
}

/**
 * A document of the issued mdoc, authenticated by a device MAC over [transcript] (ISO/IEC 18013-5:2021, 9.1.3.5), with
 * the key the holder's device key [holder] agrees with the reader's ephemeral key [eReaderKey].
 */
private suspend fun Issuance.macDocument(
    transcript: SessionTranscript,
    eReaderKey: KeyAgreementPublicValue.ECDH,
    holder: KeyMaterial = holderKey,
): Document {
    val issuerSigned = (issue(CredentialRepresentation.ISO_MDOC) as Issuer.IssuedCredential.Iso).issuerSigned
    val namespaces = ByteStringWrapper(DeviceNameSpaces(emptyMap()))
    val unsigned = Document(scheme.isoDocType, issuerSigned, DeviceSigned(namespaces, DeviceAuth()))
    val sharedSecret = (holder.getUnderLyingSigner() as ECDSASigner).keyAgreement(eReaderKey)
    val eMacKey = HKDF.SHA256(info = "EMacKey".encodeToByteArray()).deriveKey(
        salt = Digest.SHA256.digest(transcript.sessionTranscriptBytes()),
        ikm = sharedSecret,
        derivedKeyLength = 256.bit,
    )
    val deviceMac = CoseMacCreator(CoseAlgorithm.MAC.HS256, eMacKey).mac0(
        header = CoseHeaderMdoc(algorithm = CoseAlgorithm.MAC.HS256),
        payload = unsigned.deviceAuthenticationBytes(transcript),
        payloadSerializer = ByteArraySerializer(),
        headerSerializer = CoseHeaderMdoc.serializer(),
        detached = true,
    )
    return unsigned.copy(deviceSigned = DeviceSigned(namespaces, DeviceAuth(deviceMac = deviceMac)))
}

val PresentationValidationTest by matrixSuite {

    "SD-JWT" - {
        "with a key binding JWT of the bound key, answering the request, is accepted" {
            val issuance = issuance()
            val sdJwt = issuance.presentedSdJwt()
            val keyBindingJwt = keyBinding(sdJwt, issuance.holderKey)
            val result = issuance.validatePresentation(PresentationValidationInput.SdJwt(sdJwt + keyBindingJwt))

            result.report.decision shouldBe ACCEPTED
            result.checks shouldBe PresentationChecks(Passed, Passed, Passed, Passed, Passed, Passed)
            result.report.children.shouldHaveSize(1).single().decision shouldBe ACCEPTED
            val presentation = result.presentation.shouldBeInstanceOf<ValidatedPresentation.SdJwt>()
            presentation.keyBinding.shouldNotBeNull().toString() shouldBe keyBindingJwt
            presentation.sdJwtSigned.serialize() shouldBe sdJwt + keyBindingJwt
        }

        "a withheld disclosure does not count as a missing claim, as presentations disclose selectively" {
            val issuance = issuance()
            val sdJwt = issuance.presentedSdJwt()
            val result = issuance.validatePresentation(
                PresentationValidationInput.SdJwt(sdJwt + keyBinding(sdJwt, issuance.holderKey)),
                policy = strictPolicy.copy(requiredClaims = RequiredClaimsPolicy.RequireMandatory),
            )

            result.report.decision shouldBe ACCEPTED
            result.report.children.single().checks.shouldBeInstanceOf<CredentialChecks>()
                .requiredClaims.outcome shouldBe NotApplicable
        }

        "without a key binding JWT is rejected if holder binding is required" {
            val issuance = issuance()
            val result = issuance.validatePresentation(PresentationValidationInput.SdJwt(issuance.presentedSdJwt()))

            result.report.decision shouldBe REJECTED
            result.checks.parsing.shouldBeInstanceOf<Failed>()
            result.presentation.shouldBeNull()
        }

        "without holder binding required, the key binding JWT is neither checked nor returned" {
            val issuance = issuance()
            val sdJwt = issuance.presentedSdJwt()
            val unchecked = keyBinding(sdJwt, EphemeralKeyWithoutCert(), challenge = "another challenge")

            listOf(sdJwt, sdJwt + unchecked).forEach { compact ->
                val result = issuance.validatePresentation(
                    PresentationValidationInput.SdJwt(compact),
                    presentationContext(requireHolderBinding = false),
                )
                result.report.decision shouldBe ACCEPTED
                result.checks.signature shouldBe NotApplicable
                val presentation = result.presentation.shouldBeInstanceOf<ValidatedPresentation.SdJwt>()
                presentation.keyBinding.shouldBeNull()
                presentation.sdJwtSigned.serialize() shouldBe sdJwt
            }
        }

        "a key binding JWT signed by another key than cnf fails the signature" {
            val issuance = issuance()
            val sdJwt = issuance.presentedSdJwt()
            val result = issuance.validatePresentation(
                PresentationValidationInput.SdJwt(sdJwt + keyBinding(sdJwt, EphemeralKeyWithoutCert()))
            )

            result.checks.signature.shouldBeInstanceOf<Failed>()
            result.checks.challenge.shouldBeInstanceOf<Blocked>()
        }

        "a key binding JWT signed with an algorithm the kb-jwt_alg_values of the request do not list fails" {
            val issuance = issuance()
            val sdJwt = issuance.presentedSdJwt()
            val input = PresentationValidationInput.SdJwt(sdJwt + keyBinding(sdJwt, issuance.holderKey))
            val listing = { algorithm: JwsAlgorithm ->
                VpFormatsSupported(
                    dcSdJwt = SupportedAlgorithmsContainerSdJwt(kbJwtAlgorithmStrings = setOf(algorithm.identifier))
                )
            }

            val accepted = issuance.validatePresentation(
                input, presentationContext(acceptedAlgorithms = listing(JwsAlgorithm.Signature.ES256))
            )
            val rejected = issuance.validatePresentation(
                input, presentationContext(acceptedAlgorithms = listing(JwsAlgorithm.Signature.ES384))
            )

            accepted.checks.signature shouldBe Passed
            rejected.checks.signature.shouldBeInstanceOf<Failed>()
            rejected.report.decision shouldBe REJECTED
        }

        "an SD-JWT without cnf fails the signature of the key binding JWT, whichever key signed it" {
            val issuance = issuance()
            val sdJwt = issuance.sdJwtWithPayload { JsonObject(it - "cnf") }

            listOf(issuance.holderKey, EphemeralKeyWithoutCert()).forEach { signer ->
                issuance.validatePresentation(PresentationValidationInput.SdJwt(sdJwt + keyBinding(sdJwt, signer)))
                    .checks.signature.shouldBeInstanceOf<Failed>()
            }
        }

        "another nonce, audience, or sd_hash fails" {
            val issuance = issuance()
            val sdJwt = issuance.presentedSdJwt()
            val key = issuance.holderKey

            issuance.validatePresentation(PresentationValidationInput.SdJwt(sdJwt + keyBinding(sdJwt, key, "other")))
                .checks.challenge.shouldBeInstanceOf<Failed>()
            val otherAudience = keyBinding(sdJwt, key, audience = "other")
            issuance.validatePresentation(PresentationValidationInput.SdJwt(sdJwt + otherAudience))
                .checks.audience.shouldBeInstanceOf<Failed>()
            issuance.validatePresentation(
                PresentationValidationInput.SdJwt(sdJwt + keyBinding(sdJwt, key, sdHash = Random.nextBytes(32)))
            ).checks.presentationBinding.shouldBeInstanceOf<Failed>()
        }

        "another type of key binding JWT fails parsing" {
            val issuance = issuance()
            val sdJwt = issuance.presentedSdJwt()

            issuance.validatePresentation(
                PresentationValidationInput.SdJwt(sdJwt + keyBinding(sdJwt, issuance.holderKey, type = "jwt"))
            ).checks.parsing.shouldBeInstanceOf<Failed>()
        }

        "the creation time of the key binding JWT is checked with the leeway, whether or not timeliness is required" - {
            listOf(4.minutes to Passed::class, 6.minutes to Failed::class)
                .asData(nameFn = { (age, _) -> "$age old" }) test { (age, expected) ->
                    val issuance = issuance()
                    val sdJwt = issuance.presentedSdJwt()
                    val old = keyBinding(sdJwt, issuance.holderKey, issuedAt = Clock.System.now() - age)
                    listOf(true, false).forEach { requireTimeliness ->
                        issuance.validatePresentation(
                            PresentationValidationInput.SdJwt(sdJwt + old),
                            policy = strictPolicy.copy(requireTimeliness = requireTimeliness),
                        ).checks.proofTime::class shouldBe expected
                    }
                }
        }

        "transaction data requires the key binding JWT to carry its hashes" {
            val issuance = issuance()
            val sdJwt = issuance.presentedSdJwt()
            val transactionData = listOf<TransactionDataBase64Url>(JsonPrimitive("eyJ0eXBlIjoidGVzdCJ9"))
            val hashes = transactionData.map { it.digest(Digest.SHA256) }
            // Transaction data requires holder binding, even if the credential query does not
            val context = presentationContext(requireHolderBinding = false, transactionData = transactionData)

            issuance.validatePresentation(
                PresentationValidationInput.SdJwt(
                    sdJwt + keyBinding(sdJwt, issuance.holderKey, transactionDataHashes = hashes)
                ),
                context,
            ).report.decision shouldBe ACCEPTED
            issuance.validatePresentation(
                PresentationValidationInput.SdJwt(sdJwt + keyBinding(sdJwt, issuance.holderKey)),
                context,
            ).checks.presentationBinding.shouldBeInstanceOf<Failed>()
            issuance.validatePresentation(PresentationValidationInput.SdJwt(sdJwt), context)
                .checks.parsing.shouldBeInstanceOf<Failed>()
        }
    }

    "VP-JWT" - {
        "signed by the holder the credentials are bound to, answering the request, is accepted" {
            val issuance = issuance()
            val vcs = listOf(issuance.vcJwt(), issuance.vcJwt())
            val result = issuance.validatePresentation(PresentationValidationInput.VpJwt(issuance.vpJwt(vcs)))

            result.report.decision shouldBe ACCEPTED
            result.report.children.shouldHaveSize(2)
            result.presentation.shouldBeInstanceOf<ValidatedPresentation.VpJwt>().credentials.shouldHaveSize(2)
        }

        "signed with an algorithm the alg_values of the request do not list fails" {
            val issuance = issuance()
            val input = PresentationValidationInput.VpJwt(issuance.vpJwt(listOf(issuance.vcJwt())))
            val listing = { algorithm: JwsAlgorithm ->
                VpFormatsSupported(
                    vcJwt = SupportedAlgorithmsContainerJwt(algorithmStrings = setOf(algorithm.identifier))
                )
            }

            val accepted = issuance.validatePresentation(
                input, presentationContext(acceptedAlgorithms = listing(JwsAlgorithm.Signature.ES256))
            )
            val rejected = issuance.validatePresentation(
                input, presentationContext(acceptedAlgorithms = listing(JwsAlgorithm.Signature.ES384))
            )

            accepted.checks.signature shouldBe Passed
            rejected.checks.signature.shouldBeInstanceOf<Failed>()
        }

        "another nonce or audience fails" {
            val issuance = issuance()
            val vcs = listOf(issuance.vcJwt())

            issuance.validatePresentation(PresentationValidationInput.VpJwt(issuance.vpJwt(vcs, challenge = "other")))
                .checks.challenge.shouldBeInstanceOf<Failed>()
            issuance.validatePresentation(PresentationValidationInput.VpJwt(issuance.vpJwt(vcs, audience = "other")))
                .checks.audience.shouldBeInstanceOf<Failed>()
        }

        "an iss of the JWK thumbprint of the signing key identifies it" {
            val issuance = issuance()
            val vp = issuance.vpJwt(listOf(issuance.vcJwt()), issuer = issuance.holderKey.jsonWebKey.jwkThumbprint)

            issuance.validatePresentation(PresentationValidationInput.VpJwt(vp)).report.decision shouldBe ACCEPTED
        }

        "a jti other than the id of the presentation, or another type than VerifiablePresentation, fails parsing" {
            val issuance = issuance()
            val vcs = listOf(issuance.vcJwt())
            val otherType = VerifiablePresentation(id = "urn:uuid:${uuid4()}", type = "other", verifiableCredential = vcs)

            listOf(issuance.vpJwt(vcs, jwtId = "urn:uuid:${uuid4()}"), issuance.vpJwt(vcs, vp = otherType)).forEach {
                issuance.validatePresentation(PresentationValidationInput.VpJwt(it)).checks.parsing
                    .shouldBeInstanceOf<Failed>()
            }
        }

        "an iss that does not identify the signing key fails the signature" {
            val issuance = issuance()
            val vp = issuance.vpJwt(listOf(issuance.vcJwt()), issuer = EphemeralKeyWithoutCert().publicKey.didEncoded)

            issuance.validatePresentation(PresentationValidationInput.VpJwt(vp)).checks.signature
                .shouldBeInstanceOf<Failed>()
        }

        "credentials bound to another key than the one that signed the presentation are rejected" {
            val issuance = issuance()
            val vp = issuance.vpJwt(listOf(issuance.vcJwt()), signer = EphemeralKeyWithoutCert())
            val result = issuance.validatePresentation(PresentationValidationInput.VpJwt(vp))

            result.report.decision shouldBe REJECTED
            result.report.children.single().checks.shouldBeInstanceOf<CredentialChecks>().holderBinding
                .shouldBeInstanceOf<Failed>()
        }

        "an unparseable presentation fails parsing, without credentials" {
            val result = issuance().validatePresentation(PresentationValidationInput.VpJwt("not a jws"))

            result.report.decision shouldBe REJECTED
            result.checks.parsing.shouldBeInstanceOf<Failed>()
            result.report.children.shouldBeEmpty()
        }
    }

    "VC-JWT without presentation" - {
        "is rejected if holder binding is required, and accepted otherwise" {
            val issuance = issuance()
            val input = PresentationValidationInput.VcJwt(issuance.vcJwt())

            issuance.validatePresentation(input).checks.signature.shouldBeInstanceOf<Failed>()
            issuance.validatePresentation(input, presentationContext(requireHolderBinding = false)).let {
                it.report.decision shouldBe ACCEPTED
                it.presentation.shouldBeInstanceOf<ValidatedPresentation.VcJwt>()
            }
        }
    }

    "mdoc document" - {
        "with a device signature of the device key over the session transcript is accepted" {
            val issuance = issuance()
            val transcript = sessionTranscript()
            val result = issuance.validatePresentation(
                PresentationValidationInput.MdocDocument(issuance.document(transcript)),
                presentationContext(sessionTranscript = transcript),
            )

            result.report.decision shouldBe ACCEPTED
            result.checks.signature shouldBe Passed
            result.checks.challenge shouldBe NotApplicable
            result.presentation.shouldBeInstanceOf<ValidatedPresentation.MdocDocument>()
        }

        "a device signature over another session transcript, or by another key, fails" {
            val issuance = issuance()
            val transcript = sessionTranscript()

            issuance.validatePresentation(
                PresentationValidationInput.MdocDocument(issuance.document(sessionTranscript())),
                presentationContext(sessionTranscript = transcript),
            ).checks.signature.shouldBeInstanceOf<Failed>()
            issuance.validatePresentation(
                PresentationValidationInput.MdocDocument(issuance.document(transcript, EphemeralKeyWithoutCert())),
                presentationContext(sessionTranscript = transcript),
            ).checks.signature.shouldBeInstanceOf<Failed>()
        }

        "device authentication is required for key-bound mdocs, and allowed for them only" - {
            class Case(
                val name: String,
                val keyBound: Boolean,
                val deviceSigned: Boolean,
                val requireHolderBinding: Boolean,
                val decision: ValidationDecision,
            )
            listOf(
                Case("not key-bound", false, false, requireHolderBinding = false, ACCEPTED),
                Case("not key-bound, holder binding required", false, false, requireHolderBinding = true, REJECTED),
                Case("not key-bound, but device-signed", false, true, requireHolderBinding = false, REJECTED),
                Case("key-bound, without holder binding required", true, true, requireHolderBinding = false, ACCEPTED),
                Case("key-bound, but not device-signed", true, false, requireHolderBinding = false, REJECTED),
            ).asData(nameFn = { it.name }) test { case ->
                val issuance = issuance()
                val transcript = sessionTranscript()
                val issuerSigned =
                    if (case.keyBound) issuance.issueMdoc(null).issuerSigned else issuance.issueNonKeyBoundMdoc()
                val document =
                    if (case.deviceSigned) issuance.document(transcript, issuerSigned = issuerSigned)
                    else Document(scheme.isoDocType, issuerSigned)

                val result = issuance.validatePresentation(
                    PresentationValidationInput.MdocDocument(document),
                    PresentationContext.forMdoc(transcript, requireHolderBinding = case.requireHolderBinding),
                )

                result.report.decision shouldBe case.decision
            }
        }

        "an mDL that is not key-bound is rejected, also if the request requires no holder binding" {
            val issuance = issuance()
            val mdl = issuance.issueMdocWithMso { it.copy(docType = MDL_DOCTYPE, deviceKeyInfo = null) }

            val result = issuance.validatePresentation(
                PresentationValidationInput.MdocDocument(Document(MDL_DOCTYPE, mdl)),
                PresentationContext.forMdoc(sessionTranscript(), requireHolderBinding = false),
                strictPolicy.copy(trust = TrustPolicy.IntegrityOnly),
            )

            result.report.decision shouldBe REJECTED
            result.report.firstRejection().shouldNotBeNull().message shouldBe "The mDL is not bound to a device key"
        }

        "a non-key-bound mdoc is rejected for transaction data, which need holder binding" {
            val issuance = issuance()
            val document = Document(scheme.isoDocType, issuance.issueNonKeyBoundMdoc())

            val result = issuance.validatePresentation(
                PresentationValidationInput.MdocDocument(document),
                presentationContext(requireHolderBinding = false, transactionData = listOf(JsonPrimitive("e30"))),
            )

            result.report.decision shouldBe REJECTED
        }

        "device-signed data elements are accepted only if the MSO authorizes the device key for each" - {
            val deviceSigned = DeviceNameSpaces(
                mapOf("org.example" to DeviceSignedItemList(listOf(DeviceSignedItem("a", "1"), DeviceSignedItem("b", "2"))))
            )
            mapOf(
                "by name space" to (KeyAuthorization(namespaces = arrayOf("org.example")) to ACCEPTED),
                "by data element" to
                        (KeyAuthorization(dataElements = mapOf("org.example" to arrayOf("a", "b"))) to ACCEPTED),
                "one data element only" to
                        (KeyAuthorization(dataElements = mapOf("org.example" to arrayOf("a"))) to REJECTED),
                "another name space" to (KeyAuthorization(namespaces = arrayOf("org.example.other")) to REJECTED),
                "without authorizations" to (null to REJECTED),
            ).forEach { (name, case) ->
                name {
                    val (keyAuthorizations, decision) = case
                    val issuance = issuance()
                    val transcript = sessionTranscript()
                    val document = issuance.document(
                        transcript, deviceSigned = deviceSigned, keyAuthorizations = keyAuthorizations
                    )

                    val result = issuance.validatePresentation(
                        PresentationValidationInput.MdocDocument(document),
                        presentationContext(sessionTranscript = transcript),
                    )

                    result.report.decision shouldBe decision
                    (result.checks.signature == Passed) shouldBe (decision == ACCEPTED)
                }
            }
        }

        "deviceauth_alg_values accept ES256 by a P-256 key if they list ES256 or ESP256 (OpenID4VP 1.0, B.2.2)" {
            val issuance = issuance()
            val transcript = sessionTranscript()
            val input = PresentationValidationInput.MdocDocument(issuance.document(transcript))
            val listing = { algorithm: CoseAlgorithm.Signature ->
                VpFormatsSupported(
                    msoMdoc = SupportedAlgorithmsContainerIso(deviceAuthAlgorithmInts = setOf(algorithm.coseValue))
                )
            }

            val outcomes = listOf(
                CoseAlgorithm.Signature.ES256,
                CoseAlgorithm.Signature.ESP256,
                CoseAlgorithm.Signature.ES384,
                CoseAlgorithm.Signature.ESP384,
            ).associateWith { algorithm ->
                issuance.validatePresentation(
                    input,
                    presentationContext(sessionTranscript = transcript, acceptedAlgorithms = listing(algorithm)),
                ).checks.signature
            }

            outcomes[CoseAlgorithm.Signature.ES256] shouldBe Passed
            outcomes[CoseAlgorithm.Signature.ESP256] shouldBe Passed
            outcomes[CoseAlgorithm.Signature.ES384].shouldBeInstanceOf<Failed>()
            outcomes[CoseAlgorithm.Signature.ESP384].shouldBeInstanceOf<Failed>()
        }

        "without a session transcript the device signature is blocked" {
            val issuance = issuance()

            val document = issuance.document(sessionTranscript())
            issuance.validatePresentation(PresentationValidationInput.MdocDocument(document))
                .checks.signature.shouldBeInstanceOf<Blocked>()
        }

        "with a device MAC agreed with the reader's ephemeral key over the session transcript is accepted" {
            val issuance = issuance()
            val transcript = sessionTranscript()
            val eReaderKey = issuance.readerKey()
            val result = issuance.validatePresentation(
                PresentationValidationInput.MdocDocument(issuance.macDocument(transcript, eReaderKey.publicValue)),
                PresentationContext.forMdoc(transcript, eReaderKey),
            )

            result.report.decision shouldBe ACCEPTED
            result.checks.signature shouldBe Passed
            result.checks.challenge shouldBe NotApplicable
            result.checks.audience shouldBe NotApplicable
            result.presentation.shouldBeInstanceOf<ValidatedPresentation.MdocDocument>()
        }

        "a device MAC agreed with another reader key, over another session transcript, or by another key, fails" {
            val issuance = issuance()
            val transcript = sessionTranscript()
            val eReaderKey = issuance.readerKey()
            val otherReaderKey = issuance.readerKey()

            listOf(
                issuance.macDocument(transcript, otherReaderKey.publicValue),
                issuance.macDocument(sessionTranscript(), eReaderKey.publicValue),
                issuance.macDocument(transcript, eReaderKey.publicValue, EphemeralKeyWithoutCert()),
            ).forEach { document ->
                issuance.validatePresentation(
                    PresentationValidationInput.MdocDocument(document),
                    PresentationContext.forMdoc(transcript, eReaderKey),
                ).checks.signature.shouldBeInstanceOf<Failed>()
            }
        }

        "without the reader's ephemeral key the device MAC is blocked" {
            val issuance = issuance()
            val transcript = sessionTranscript()
            val eReaderKey = issuance.readerKey()

            issuance.validatePresentation(
                PresentationValidationInput.MdocDocument(issuance.macDocument(transcript, eReaderKey.publicValue)),
                PresentationContext.forMdoc(transcript),
            ).checks.signature.shouldBeInstanceOf<Blocked>()
        }

        "a document type other than the one of the MSO fails the credential's semantics" {
            val issuance = issuance()
            val transcript = sessionTranscript()
            val result = issuance.validatePresentation(
                PresentationValidationInput.MdocDocument(issuance.document(transcript, docType = "org.example.other")),
                presentationContext(sessionTranscript = transcript),
            )

            result.report.decision shouldBe REJECTED
            result.report.children.single().checks.shouldBeInstanceOf<CredentialChecks>().semantics
                .shouldBeInstanceOf<Failed>()
        }
    }

    "a context for mdoc device authentication rejects a key binding JWT, even one without nonce and audience" {
        val issuance = issuance()
        val sdJwt = issuance.presentedSdJwt()
        val result = issuance.validatePresentation(
            PresentationValidationInput.SdJwt(sdJwt + keyBinding(sdJwt, issuance.holderKey, challenge = "", audience = "")),
            PresentationContext.forMdoc(sessionTranscript()),
        )

        result.report.decision shouldBe REJECTED
        result.checks.challenge.shouldBeInstanceOf<Failed>()
        result.checks.audience.shouldBeInstanceOf<Failed>()
    }

    "a context of a challenge session carries the consumed challenge" {
        val verifier = NonceChallengeVerifier(verifierId = "verifier")
        val request = verifier.createPresentationRequest()

        verifier.consumeChallenge(request.nonce).context(audience = AUDIENCE).challenge shouldBe request.nonce
    }
}

/**
 * An ephemeral reader key on the curve of the holder's device key, as the device MAC needs one key agreement of both
 * (ISO/IEC 18013-5:2021, 9.1.3.5).
 */
private suspend fun Issuance.readerKey() =
    KeyAgreementPrivateValue.ECDH.Ephemeral((holderKey.publicKey as EcdsaPublicKey).curve)
