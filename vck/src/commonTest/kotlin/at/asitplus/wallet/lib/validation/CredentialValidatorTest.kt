package at.asitplus.wallet.lib.validation

import at.asitplus.iso.CoseHeaderMdoc
import at.asitplus.iso.IssuerSigned
import at.asitplus.iso.IssuerSignedItem
import at.asitplus.iso.IssuerSignedList
import at.asitplus.iso.KeyAuthorization
import at.asitplus.iso.MobileSecurityObject
import at.asitplus.iso.ValueDigest
import at.asitplus.iso.ValueDigestList
import at.asitplus.openid.OidcUserInfo
import at.asitplus.openid.OidcUserInfoExtended
import at.asitplus.openid.truncateToSeconds
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.io.Base64UrlStrict
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.CredentialToBeIssued
import at.asitplus.wallet.lib.agent.DummyCredentialDataProvider
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.FixedTimePeriodProvider
import at.asitplus.wallet.lib.agent.InMemoryIssuerCredentialStore
import at.asitplus.wallet.lib.agent.Issuer
import at.asitplus.wallet.lib.agent.IssuerAgent
import at.asitplus.wallet.lib.agent.StatusListAgent
import at.asitplus.wallet.lib.agent.TestCertificateAuthority
import at.asitplus.wallet.lib.agent.validation.StatusListTokenResolver
import at.asitplus.wallet.lib.cbor.CoseHeaderCertificate
import at.asitplus.wallet.lib.cbor.CoseHeaderNone
import at.asitplus.wallet.lib.cbor.SignCose
import at.asitplus.wallet.lib.cbor.cborHead
import at.asitplus.wallet.lib.cbor.cborMap
import at.asitplus.wallet.lib.data.AtomicAttribute2023
import at.asitplus.wallet.lib.data.ConstantIndex
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation
import at.asitplus.wallet.lib.data.SdJwtConstants
import at.asitplus.wallet.lib.data.SelectiveDisclosureItem
import at.asitplus.wallet.lib.data.SelectiveDisclosureItem.Companion.hashDisclosure
import at.asitplus.wallet.lib.data.StatusListJwt
import at.asitplus.wallet.lib.data.VerifiableCredentialJws
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.RevocationListInfo
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.StatusListInfo
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.primitives.TokenStatus
import at.asitplus.wallet.lib.data.rfc3986.toUri
import at.asitplus.wallet.lib.data.toJsonElement
import at.asitplus.wallet.lib.extensions.supportedSdAlgorithms
import at.asitplus.wallet.lib.jws.JwsHeaderModifierFun
import at.asitplus.wallet.lib.jws.JwsHeaderSdJwtVc
import at.asitplus.wallet.lib.jws.decodeProtectedHeader
import at.asitplus.wallet.lib.jws.patchHeader
import at.asitplus.wallet.lib.validation.CheckOutcome.Blocked
import at.asitplus.wallet.lib.validation.CheckOutcome.Failed
import at.asitplus.wallet.lib.validation.CheckOutcome.NotApplicable
import at.asitplus.wallet.lib.validation.CheckOutcome.Passed
import at.asitplus.wallet.lib.validation.ValidationDecision.ACCEPTED
import at.asitplus.wallet.lib.validation.ValidationDecision.REJECTED
import at.asitplus.wallet.sdjwt.SdJwtTypeMetadata
import at.asitplus.wallet.sdjwt.SdJwtVcType
import at.asitplus.wallet.mdl.MDL_DOCTYPE
import com.benasher44.uuid.uuid4
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldNotBeEmpty
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

/** The digests of [disclosure] with every hash function a payload's `_sd_alg` may name (RFC 9901, 4.1.1, 4.2.3). */
private suspend fun digestsOf(disclosure: String): Map<Digest, String> =
    supportedSdAlgorithms.associateWith { disclosure.hashDisclosure(it) }

/** The one of [digests] with the hash function of this payload's `_sd_alg` (RFC 9901, 4.1.1, 4.2.3). */
private fun JsonObject.digestOf(digests: Map<Digest, String>) =
    JsonPrimitive(digests.getValue(sdJwtDigest(this[SdJwtConstants.SD_ALG]?.jsonPrimitive?.content)))

private val integrityOnly = strictPolicy.copy(trust = TrustPolicy.IntegrityOnly, status = StatusPolicy.Skip)

private suspend fun Issuance.validate(
    issued: Issuer.IssuedCredential,
    policy: ValidationPolicy = strictPolicy,
    validator: CredentialValidator = validator(),
    holderBinding: HolderBindingPolicy = HolderBindingPolicy.RequireExpectedKey,
    context: CredentialValidationContext = context(),
) = validator.validate(issued.input(), policy.copy(holderBinding = holderBinding), context)

private val CredentialValidationResult.checks get() = report.checks.shouldBeInstanceOf<CredentialChecks>()

private fun Issuer.IssuedCredential.issuedAt(): Instant? = when (this) {
    is Issuer.IssuedCredential.VcJwt -> vc.issuanceDate
    is Issuer.IssuedCredential.VcSdJwt -> sdJwtVc.issuedAt
    is Issuer.IssuedCredential.Iso -> issuerSigned.issuerAuth.payload?.validityInfo?.signed
}

/** Replaces the payload of a JWS, keeping its header and signature. */
private fun String.withPayloadOf(other: String) =
    split(".").let { parts -> "${parts[0]}.${other.split(".")[1]}.${parts[2]}" }

val CredentialValidatorTest by matrixSuite {

    "every format" - {
        listOf(CredentialRepresentation.PLAIN_JWT, CredentialRepresentation.SD_JWT, CredentialRepresentation.ISO_MDOC)
            .asData(nameFn = { "$it" }) - { representation ->

                "a credential is issued at the time of the clock, unless backdated with the deprecated offset" {
                    val issuance = issuance()
                    val now = Clock.System.now().truncateToSeconds()
                    val clock = object : Clock {
                        override fun now() = now
                    }
                    val keyMaterial = issuance.issuer.keyMaterial
                    val identifier = "https://issuer.example.com/".toUri()
                    val credential = DummyCredentialDataProvider
                        .getCredential(issuance.holderKey.publicKey, scheme, representation).getOrThrow()

                    @Suppress("DEPRECATION")
                    val issued = listOf(
                        IssuerAgent(keyMaterial, clock = clock, identifier = identifier),
                        IssuerAgent(keyMaterial, clock = clock, issuanceOffset = -(3.minutes), identifier = identifier),
                    ).map { it.issueCredential(credential).getOrThrow().issuedAt() }

                    issued shouldBe listOf(now, now - 3.minutes)
                }

                "an issued credential is accepted under a strict policy" {
                    val issuance = issuance()
                    val result = issuance.validate(issuance.issue(representation))

                    result.report.decision shouldBe ACCEPTED
                    result.credential.shouldNotBeNull()
                    result.unacceptedCredential shouldBe result.credential
                    result.checks.issuerTrust.outcome shouldBe Passed
                    result.checks.issuerTrust.source shouldBe "test issuers"
                    result.checks.holderBinding shouldBe Passed
                    result.checks.timeliness.outcome shouldBe Passed
                    result.checks.status.mechanisms.single().observed shouldBe TokenStatus.Valid
                    result.checks.disclosedItems.forEach { it.digest shouldBe Passed }
                }

                "an issuer of another authority is not trusted, and the status is not resolved then" {
                    val issuance = issuance()
                    val other = issuance()
                    val result = issuance.validate(other.issue(representation))

                    result.report.decision shouldBe REJECTED
                    result.credential.shouldBeNull()
                    result.checks.issuerTrust.outcome.shouldBeInstanceOf<Failed>()
                    result.checks.status.claim.shouldBeInstanceOf<Blocked>()
                    result.checks.status.mechanisms.shouldBeEmpty()
                }

                "a credential of an untrusted issuer is left to the user to accept nonetheless" {
                    val issuance = issuance()
                    val other = issuance()
                    val result = issuance.validate(other.issue(representation), context = other.context())

                    result.report.decision shouldBe REJECTED
                    result.credential.shouldBeNull()
                    result.report.isIntactCredential() shouldBe true
                    result.unacceptedCredential.shouldNotBeNull()
                }

                "without trust anchors trust is blocked, unless the policy only requires integrity" {
                    val issuance = issuance()
                    val issued = issuance.issue(representation)
                    val untrusting = CredentialValidator()

                    issuance.validate(issued, validator = untrusting).checks.issuerTrust.outcome
                        .shouldBeInstanceOf<Blocked>()
                    issuance.validate(issued, integrityOnly, untrusting).let {
                        it.report.decision shouldBe ACCEPTED
                        it.checks.issuerTrust.outcome shouldBe NotApplicable
                        it.checks.status.claim shouldBe NotApplicable
                    }
                }

                "a credential bound to another key fails holder binding, unless binding is not required" {
                    val issuance = issuance()
                    val issued = issuance.issue(representation)
                    val otherKey =
                        CredentialValidationContext(expectedHolderKeys = setOf(EphemeralKeyWithoutCert().publicKey))

                    issuance.validate(issued, context = otherKey).let {
                        it.checks.holderBinding.shouldBeInstanceOf<Failed>()
                        it.unacceptedCredential.shouldBeNull()
                    }
                    issuance.validate(issued, holderBinding = HolderBindingPolicy.None, context = otherKey).let {
                        it.report.decision shouldBe ACCEPTED
                        it.checks.holderBinding shouldBe NotApplicable
                    }
                    issuance.validate(issued, context = CredentialValidationContext()).checks.holderBinding
                        .shouldBeInstanceOf<Blocked>()
                }

                "a credential of another type than expected fails semantics" {
                    val issuance = issuance()
                    val issued = issuance.issue(representation)
                    val result = issuance.validate(issued, context = issuance.context("urn:other"))

                    result.report.decision shouldBe REJECTED
                    result.checks.semantics.shouldBeInstanceOf<Failed>()
                    result.unacceptedCredential.shouldBeNull()
                }

                "a revoked credential fails its status" {
                    val issuance = issuance()
                    val issued = issuance.issue(representation)
                    val index = issued.status().shouldBeInstanceOf<StatusListInfo>().index
                    issuance.statusListAgent.revokeCredentialByIndex(FixedTimePeriodProvider.timePeriod, index)

                    val result = issuance.validate(issued)
                    result.report.decision shouldBe REJECTED
                    result.checks.status.mechanisms.single().observed shouldBe TokenStatus.Invalid
                    result.unacceptedCredential.shouldNotBeNull()
                }

                "an expired credential is accepted only if timeliness is not required, and its status is resolved" {
                    val issuance = issuance()
                    val issued = issuance.issue(representation)
                    val later = object : Clock {
                        override fun now(): Instant = Clock.System.now() + 1.days
                    }
                    val policy = strictPolicy.copy(
                        trust = TrustPolicy.IntegrityOnly,
                        status = StatusPolicy.RequireClaim(TrustPolicy.IntegrityOnly),
                    )

                    issuance.validate(issued, policy, issuance.validator(later)).let {
                        it.report.decision shouldBe REJECTED
                        it.unacceptedCredential.shouldNotBeNull()
                        it.checks.timeliness.outcome.shouldBeInstanceOf<Failed>()
                            .throwable.shouldBeInstanceOf<TimelinessException>()
                        it.checks.status.claim.shouldBeInstanceOf<Blocked>()
                    }
                    issuance.validate(issued, policy.copy(requireTimeliness = false), issuance.validator(later)).let {
                        it.checks.timeliness.outcome.shouldBeInstanceOf<Failed>()
                        it.checks.status.claim shouldBe Passed
                        it.checks.status.mechanisms.shouldNotBeEmpty()
                    }
                }

                "malformed input fails parsing and blocks everything else" {
                    val input = when (representation) {
                        CredentialRepresentation.PLAIN_JWT -> CredentialValidationInput.VcJwt("not a jws")
                        CredentialRepresentation.SD_JWT -> CredentialValidationInput.SdJwtVc("not an sd-jwt~")
                        CredentialRepresentation.ISO_MDOC -> CredentialValidationInput.IsoMdoc(byteArrayOf(1, 2, 3))
                    }
                    val result = issuance().validator().validate(input, strictPolicy)

                    result.report.decision shouldBe REJECTED
                    result.unacceptedCredential.shouldBeNull()
                    result.checks.parsing.shouldBeInstanceOf<Failed>()
                    result.checks.issuerSignature.shouldBeInstanceOf<Blocked>()
                    result.checks.issuerTrust.outcome.shouldBeInstanceOf<Blocked>()
                }
            }
    }

    "VC-JWT and SD-JWT with a signature over another payload fail the signature" {
        val issuance = issuance()
        val vc = issuance.issue(CredentialRepresentation.PLAIN_JWT) as Issuer.IssuedCredential.VcJwt
        val otherVc = issuance.issue(CredentialRepresentation.PLAIN_JWT) as Issuer.IssuedCredential.VcJwt
        val forgedVc = vc.signedVcJws.raw.toString().withPayloadOf(otherVc.signedVcJws.raw.toString())
        issuance.validator().validate(CredentialValidationInput.VcJwt(forgedVc), strictPolicy).let {
            it.checks.issuerSignature.shouldBeInstanceOf<Failed>()
            it.checks.semantics.shouldBeInstanceOf<Blocked>()
            it.unacceptedCredential.shouldBeNull()
        }

        val sdJwt = issuance.issue(CredentialRepresentation.SD_JWT) as Issuer.IssuedCredential.VcSdJwt
        val otherSdJwt = issuance.issue(CredentialRepresentation.SD_JWT) as Issuer.IssuedCredential.VcSdJwt
        val forgedJws = sdJwt.signedSdJwtVc.jws.toString().withPayloadOf(otherSdJwt.signedSdJwtVc.jws.toString())
        val forgedSdJwt = sdJwt.signedSdJwtVc.serialize().replaceBefore("~", forgedJws)
        issuance.validator()
            .validate(CredentialValidationInput.SdJwtVc(forgedSdJwt), strictPolicy)
            .checks.issuerSignature.shouldBeInstanceOf<Failed>()
    }

    "VC-JWT" - {
        suspend fun Issuance.validateVcJwt(compact: String) =
            validator().validate(
                CredentialValidationInput.VcJwt(compact),
                strictPolicy.copy(holderBinding = HolderBindingPolicy.RequireExpectedKey),
                context(),
            )

        "JWT claims other than those of the credential fail semantics" {
            val issuance = issuance()
            val otherSubject = EphemeralKeyWithoutCert().publicKey.didEncoded
            listOf<(VerifiableCredentialJws) -> VerifiableCredentialJws>(
                { it.copy(issuer = "https://other.example.com/") },
                { it.copy(jwtId = "urn:uuid:${uuid4()}") },
                { it.copy(subject = otherSubject) },
                { it.copy(notBefore = it.notBefore - 1.hours) },
                { it.copy(expiration = it.expiration?.plus(1.hours)) },
                { it.copy(expiration = null) },
            ).forEach { change ->
                issuance.validateVcJwt(issuance.vcJwtWithPayload(jwt = change)).let {
                    it.report.decision shouldBe REJECTED
                    it.checks.semantics.shouldBeInstanceOf<Failed>()
                }
            }
        }

        "a credential without expiration is accepted" {
            val issuance = issuance()
            val compact = issuance.vcJwtWithPayload(
                vc = { it.copy(expirationDate = null) },
                jwt = { it.copy(expiration = null) },
            )

            issuance.validateVcJwt(compact).report.decision shouldBe ACCEPTED
        }

        "a credential issued in the future is not yet valid" {
            val issuance = issuance()
            val compact = issuance.vcJwtWithPayload(
                vc = { it.copy(issuanceDate = Clock.System.now() + 1.hours) },
                jwt = { it.copy(notBefore = it.vc.issuanceDate) },
            )

            issuance.validateVcJwt(compact).let {
                it.report.decision shouldBe REJECTED
                it.checks.semantics shouldBe Passed
                it.checks.timeliness.outcome.shouldBeInstanceOf<Failed>()
            }
        }
    }

    "VC-JWT bound by sub" - {
        suspend fun Issuance.vcJwtFor(subject: String) = issuer.issueCredential(
            CredentialToBeIssued.VcJwt(
                subject = AtomicAttribute2023(subject, ConstantIndex.AtomicAttribute2023.CLAIM_GIVEN_NAME, "Susanne").toJsonElement(),
                expiration = Clock.System.now() + 1.days,
                scheme = scheme,
                subjectPublicKey = holderKey.publicKey,
                userInfo = OidcUserInfoExtended.fromOidcUserInfo(OidcUserInfo("subject")).getOrThrow(),
            )
        ).getOrThrow()

        "the did:key of an expected key passes" {
            val issuance = issuance()
            issuance.validate(issuance.vcJwtFor(issuance.holderKey.publicKey.didEncoded), policy = integrityOnly)
                .checks.holderBinding shouldBe Passed
        }

        "the JWK thumbprint of an expected key is no key binding" {
            val issuance = issuance()
            issuance.validate(issuance.vcJwtFor(issuance.holderKey.jsonWebKey.jwkThumbprint), policy = integrityOnly)
                .checks.holderBinding.shouldBeInstanceOf<Failed>()
        }

        "the did:key of another key fails" {
            val issuance = issuance()
            val other = EphemeralKeyWithoutCert().publicKey.didEncoded
            issuance.validate(issuance.vcJwtFor(other), policy = integrityOnly)
                .checks.holderBinding.shouldBeInstanceOf<Failed>()
        }
    }

    "SD-JWT" - {
        suspend fun Issuance.sdJwt() = issue(CredentialRepresentation.SD_JWT) as Issuer.IssuedCredential.VcSdJwt

        suspend fun Issuance.validateSdJwt(compact: String) =
            validator().validate(
                CredentialValidationInput.SdJwtVc(compact),
                strictPolicy.copy(holderBinding = HolderBindingPolicy.RequireExpectedKey),
                context(),
            )

        "every supplied disclosure is reported, and applied" {
            val issuance = issuance()
            val issued = issuance.sdJwt()
            val result = issuance.validateSdJwt(issued.signedSdJwtVc.serialize())

            result.checks.disclosedItems.size shouldBe issued.signedSdJwtVc.rawDisclosures.size
            result.credential.shouldBeInstanceOf<ValidatedCredential.SdJwtVc>().let {
                it.decoded.validDisclosures.keys shouldBe issued.signedSdJwtVc.rawDisclosures.toSet()
                it.decoded.reconstructedJsonObject.keys.contains("_sd") shouldBe false
            }
        }

        "a withheld disclosure is fine" {
            val issuance = issuance()
            val issued = issuance.sdJwt().signedSdJwtVc
            val withheld = (listOf(issued.jws.toString()) + issued.rawDisclosures.drop(1))
                .joinToString("~", postfix = "~")

            issuance.validateSdJwt(withheld).report.decision shouldBe ACCEPTED
        }

        "a disclosure the payload does not reference fails its digest, and can not disappear" {
            val issuance = issuance()
            val issued = issuance.sdJwt().signedSdJwtVc
            val unreferenced =
                SelectiveDisclosureItem(Random.nextBytes(16), "extra", JsonPrimitive("value")).toDisclosure()
            val result = issuance.validateSdJwt(issued.serialize() + "$unreferenced~")

            result.report.decision shouldBe REJECTED
            result.unacceptedCredential.shouldBeNull()
            result.checks.disclosedItems.last().let {
                it.parsing shouldBe Passed
                it.digest.shouldBeInstanceOf<Failed>()
            }
        }

        "a malformed disclosure fails parsing, the others are still checked" {
            val issuance = issuance()
            val issued = issuance.sdJwt().signedSdJwtVc
            val result = issuance.validateSdJwt(issued.serialize() + "bm90IGFuIGFycmF5~")

            result.report.decision shouldBe REJECTED
            result.checks.disclosedItems.last().parsing.shouldBeInstanceOf<Failed>()
            result.checks.disclosedItems.dropLast(1).forEach { it.digest shouldBe Passed }
        }

        "a disclosure supplied twice fails its structure" {
            val issuance = issuance()
            val issued = issuance.sdJwt().signedSdJwtVc
            val result = issuance.validateSdJwt(issued.serialize() + "${issued.rawDisclosures.first()}~")

            result.report.decision shouldBe REJECTED
            result.checks.disclosedItems.last().structure.shouldBeInstanceOf<Failed>()
        }

        "a claim disclosed below a claim that must not be selectively disclosed fails its structure" {
            val issuance = issuance()
            val disclosure = SelectiveDisclosureItem(Random.nextBytes(16), "kid", JsonPrimitive("key-1")).toDisclosure()
            val disclosureDigests = digestsOf(disclosure)
            val sdJwt = issuance.sdJwtWithPayload { payload ->
                val cnf = payload.getValue("cnf").jsonObject
                val digests = JsonArray(listOf(payload.digestOf(disclosureDigests)))
                JsonObject(payload + ("cnf" to JsonObject(cnf + (SdJwtConstants.NAME_SD to digests))))
            } + "$disclosure~"

            val result = issuance.validateSdJwt(sdJwt)

            result.report.decision shouldBe REJECTED
            result.checks.disclosedItems.last().apply {
                digest shouldBe Passed
                structure.shouldBeInstanceOf<Failed>()
            }
        }

        "an array element disclosed below a claim that must not be selectively disclosed fails its structure" {
            val issuance = issuance()
            val disclosure =
                SelectiveDisclosureItem(Random.nextBytes(16), null, JsonPrimitive("urn:example")).toDisclosure()
            val disclosureDigests = digestsOf(disclosure)
            val sdJwt = issuance.sdJwtWithPayload { payload ->
                val element = JsonObject(mapOf("..." to payload.digestOf(disclosureDigests)))
                JsonObject(payload + ("aka_vcts" to JsonArray(listOf(element))))
            } + "$disclosure~"

            val result = issuance.validateSdJwt(sdJwt)

            result.report.decision shouldBe REJECTED
            result.checks.disclosedItems.last().apply {
                digest shouldBe Passed
                structure.shouldBeInstanceOf<Failed>()
            }
        }

        "a key binding JWT on an issued credential fails parsing" {
            val issuance = issuance()
            val issued = issuance.sdJwt().signedSdJwtVc
            val kb = issued.jws.toString()

            issuance.validateSdJwt(issued.serialize() + kb).checks.parsing.shouldBeInstanceOf<Failed>()
        }

        "a credential without cnf fails holder binding" {
            val issuance = issuance()
            val result = issuance.validateSdJwt(issuance.sdJwtWithPayload { JsonObject(it - "cnf") })

            result.report.decision shouldBe REJECTED
            result.checks.holderBinding.shouldBeInstanceOf<Failed>()
        }

        "a sub that does not identify the holder is fine, as cnf binds the credential" {
            val issuance = issuance()
            val sdJwt = issuance.sdJwtWithPayload { JsonObject(it + ("sub" to JsonPrimitive("urn:${uuid4()}"))) }

            issuance.validateSdJwt(sdJwt).report.decision shouldBe ACCEPTED
        }

        "type metadata in the header is accepted, and kept" {
            val issuance = issuance()
            val typeMetadata = SdJwtTypeMetadata(vct = SdJwtVcType("https://www.w3.org/2018/credentials/v1"))
            val vctm = joseCompliantSerializer.encodeToString(typeMetadata).encodeToByteArray()
                .encodeToString(Base64UrlStrict)
            val issued = issuance.issuer.issueCredential(
                DummyCredentialDataProvider.getCredential(
                    issuance.holderKey.publicKey,
                    scheme,
                    CredentialRepresentation.SD_JWT,
                ).getOrThrow().shouldBeInstanceOf<CredentialToBeIssued.VcSd>().copy(
                    modifyHeader = JwsHeaderModifierFun { it.copy(vcTypeMetadata = setOf(vctm)) }
                )
            ).getOrThrow().shouldBeInstanceOf<Issuer.IssuedCredential.VcSdJwt>()

            issuance.validateSdJwt(issued.signedSdJwtVc.serialize()).credential
                .shouldBeInstanceOf<ValidatedCredential.SdJwtVc>()
                .decoded.sdJwtSigned.jws.decodeProtectedHeader<JwsHeaderSdJwtVc>().vcTypeMetadata shouldBe setOf(vctm)
        }

        "the legacy type vc+sd-jwt fails parsing" {
            val issuance = issuance()
            val issued = issuance.sdJwt().signedSdJwtVc
            val legacy = issued.jws.patchHeader { put("typ", JsonPrimitive("vc+sd-jwt")) }
            val compact = (listOf(legacy.toString()) + issued.rawDisclosures).joinToString("~", postfix = "~")

            issuance.validateSdJwt(compact).checks.parsing.shouldBeInstanceOf<Failed>()
        }
    }

    "ISO mdoc" - {
        suspend fun Issuance.mdoc() =
            (issue(CredentialRepresentation.ISO_MDOC) as Issuer.IssuedCredential.Iso).issuerSigned

        suspend fun Issuance.validateMdoc(issuerSigned: IssuerSigned) = validator().validate(
            CredentialValidationInput.IsoMdoc(coseCompliantSerializer.encodeToByteArray(issuerSigned)),
            strictPolicy.copy(holderBinding = HolderBindingPolicy.RequireExpectedKey),
            context(),
        )

        fun IssuerSigned.items() = namespaces.shouldNotBeNull().mapValues { (_, list) -> list.entries.map { it.value } }

        fun IssuerSigned.mapItems(transform: (List<IssuerSignedItem>) -> List<IssuerSignedItem>) =
            IssuerSigned.fromIssuerSignedItems(items().mapValues { (_, items) -> transform(items) }, issuerAuth)

        "every supplied item is reported" {
            val issuance = issuance()
            val issuerSigned = issuance.mdoc()
            val result = issuance.validateMdoc(issuerSigned)

            result.report.decision shouldBe ACCEPTED
            result.checks.disclosedItems.size shouldBe issuerSigned.items().values.sumOf { it.size }
        }

        "the validity of an issued MSO has no fractions of seconds" {
            val issuance = issuance()

            val issuerSigned = issuance.mdoc()

            issuerSigned.issuerAuth.payload.shouldNotBeNull().validityInfo.apply {
                signed.nanosecondsOfSecond shouldBe 0
                validFrom.nanosecondsOfSecond shouldBe 0
                validUntil.nanosecondsOfSecond shouldBe 0
            }
        }

        "an issued MSO is not valid longer than the certificate of its issuer" {
            val issuance = issuance()
            val notAfter = issuance.issuer.keyMaterial.getCertificate().shouldNotBeNull().tbsCertificate.validUntil

            val validUntil = listOf(notAfter - 1.days, notAfter + 1.days).map { expiration ->
                val issued = issuance.issue(CredentialRepresentation.ISO_MDOC, 3.minutes, expiration)
                    .shouldBeInstanceOf<Issuer.IssuedCredential.Iso>()
                issued.issuerSigned.issuerAuth.payload.shouldNotBeNull().validityInfo.validUntil
            }

            validUntil shouldBe listOf(notAfter - 1.days, notAfter)
        }

        "no mdoc is issued with a certificate that is" - {
            listOf("expired" to -(2.days), "not yet valid" to 1.days).asData(nameFn = { it.first }) test { (_, start) ->
                val issuance = issuance()
                val issuer = IssuerAgent(
                    keyMaterial = issuance.issuerCa.issue(validFrom = Clock.System.now() + start, validity = 1.days),
                    identifier = "https://issuer.example.com/".toUri(),
                )
                val credential = DummyCredentialDataProvider
                    .getCredential(issuance.holderKey.publicKey, scheme, CredentialRepresentation.ISO_MDOC).getOrThrow()

                val result = issuer.issueCredential(credential)

                result.exceptionOrNull().shouldBeInstanceOf<IllegalArgumentException>()
            }
        }

        "an issued MSO contains the key authorizations" {
            val issuance = issuance()
            val keyAuthorizations = KeyAuthorization(dataElements = mapOf("org.example" to arrayOf("a")))

            val issuerSigned = issuance.issueMdoc(keyAuthorizations).issuerSigned

            issuerSigned.issuerAuth.payload.shouldNotBeNull()
                .deviceKeyInfo.shouldNotBeNull().keyAuthorizations shouldBe keyAuthorizations
        }

        "a non-key-bound mdoc keeps its encoding, and is accepted only if no holder key is required" {
            val issuance = issuance()
            val issuerSigned = issuance.issueNonKeyBoundMdoc()
            val input = CredentialValidationInput.IsoMdoc(coseCompliantSerializer.encodeToByteArray(issuerSigned))

            val results = listOf(
                HolderBindingPolicy.None, HolderBindingPolicy.RequireNoKey, HolderBindingPolicy.RequireExpectedKey,
            ).map { issuance.validator().validate(input, strictPolicy.copy(holderBinding = it), issuance.context()) }

            results.map { it.report.decision } shouldBe listOf(ACCEPTED, ACCEPTED, REJECTED)
            results.first().credential.shouldBeInstanceOf<ValidatedCredential.IsoMdoc>().issuerSigned.apply {
                issuerAuth.payload.shouldNotBeNull().deviceKeyInfo.shouldBeNull()
                this shouldBe issuerSigned
            }
        }

        "an mDL is only valid if it is key-bound, also if no holder binding is required" - {
            listOf(true to Passed::class, false to Failed::class)
                .asData(nameFn = { "keyBound=${it.first}" }) test { (keyBound, expected) ->
                    val issuance = issuance()
                    val mdl = issuance.issueMdocWithMso {
                        it.copy(docType = MDL_DOCTYPE, deviceKeyInfo = it.deviceKeyInfo.takeIf { keyBound })
                    }
                    val policy = strictPolicy.copy(holderBinding = HolderBindingPolicy.None)

                    val result = issuance.validator().validate(
                        CredentialValidationInput.IsoMdoc(coseCompliantSerializer.encodeToByteArray(mdl)), policy
                    )

                    result.checks.semantics::class shouldBe expected
                }
        }

        "an MSO signed while the signing certificate was valid is trusted" {
            val issuance = issuance()
            val issued = issuance.issue(CredentialRepresentation.ISO_MDOC, issuerCertificateValidity - 1.days)

            val result = issuance.validator().validate(issued.input(), strictPolicy)

            result.checks.issuerTrust.outcome shouldBe Passed
        }

        suspend fun Issuance.mdocSignedBeforeItsCertificate() = CredentialValidationInput.IsoMdoc(
            coseCompliantSerializer.encodeToByteArray(
                issueMdocWithMso {
                    val signed = it.validityInfo.signed - issuerCertificateValidity - 1.days
                    it.copy(validityInfo = it.validityInfo.copy(signed = signed))
                }
            )
        )

        "an MSO signed before the signing certificate was valid is not trusted" {
            val issuance = issuance()
            val issued = issuance.mdocSignedBeforeItsCertificate()

            val result = issuance.validator().validate(issued, strictPolicy)

            result.report.decision shouldBe REJECTED
            result.checks.issuerTrust.outcome.shouldBeInstanceOf<Failed>()
        }

        "the signing date does not matter if issuer trust is not required" {
            val issuance = issuance()
            val issued = issuance.mdocSignedBeforeItsCertificate()

            val result = issuance.validator().validate(
                issued, strictPolicy.copy(trust = TrustPolicy.IntegrityOnly)
            )

            result.checks.issuerTrust.outcome shouldBe NotApplicable
        }

        /** An mdoc whose items are encoded by [encode] from their bytes, and whose MSO holds their digests. */
        suspend fun Issuance.mdocWithItemsEncoded(encode: (ByteArray) -> ByteArray): IssuerSigned {
            val issued = mdoc()
            val mso = issued.issuerAuth.payload.shouldNotBeNull()
            val namespaces = issued.namespaces.shouldNotBeNull().mapValues { (_, list) ->
                IssuerSignedList(list.entries.map { ByteStringWrapper(it.value, encode(it.serialized)) })
            }
            val digests = namespaces.mapValues { (_, list) ->
                ValueDigestList(list.entries.map { ValueDigest(it.value.digestId, mso.digest.digest(it.itemBytes())) })
            }
            return IssuerSigned.fromIssuerSignedLists(
                namespacedItems = namespaces,
                issuerAuth = SignCose<CoseHeaderMdoc, MobileSecurityObject>(
                    issuer.keyMaterial,
                    CoseHeaderMdoc,
                    CoseHeaderNone(),
                    CoseHeaderCertificate()
                ).invoke(null, mso.copy(valueDigests = digests), MobileSecurityObject.serializer())
                    .getOrThrow(),
            )
        }

        "items encoded in another key order than this library uses match their digests" {
            val issuance = issuance()
            val reissued = issuance.mdocWithItemsEncoded { it.inReversedKeyOrder() }

            issuance.validateMdoc(reissued).report.decision shouldBe ACCEPTED
        }

        "items in a non-preferred encoding match their digests, as their bytes are kept as received" {
            val issuance = issuance()
            val reissued = issuance.mdocWithItemsEncoded { it.withNonPreferredMapSize() }

            val result = issuance.validateMdoc(reissued)

            result.report.decision shouldBe ACCEPTED
        }

        "an MSO with digests of another algorithm than SHA-256 is accepted" {
            val issuance = issuance()
            val issuerSigned = issuance.issuer.issueCredential(
                DummyCredentialDataProvider.getCredential(
                    issuance.holderKey.publicKey,
                    scheme,
                    CredentialRepresentation.ISO_MDOC,
                ).getOrThrow().shouldBeInstanceOf<CredentialToBeIssued.Iso>().copy(digest = Digest.SHA384)
            ).getOrThrow().shouldBeInstanceOf<Issuer.IssuedCredential.Iso>().issuerSigned
            val result = issuance.validateMdoc(issuerSigned)

            issuerSigned.issuerAuth.payload.shouldNotBeNull().digest shouldBe Digest.SHA384
            result.report.decision shouldBe ACCEPTED
            result.checks.disclosedItems.shouldNotBeEmpty().forEach { it.digest shouldBe Passed }
        }

        "a withheld item is fine" {
            val issuance = issuance()
            issuance.validateMdoc(issuance.mdoc().mapItems { it.drop(1) }).report.decision shouldBe ACCEPTED
        }

        "an item that does not match its digest fails" {
            val issuance = issuance()
            val changed = issuance.mdoc().mapItems { items ->
                items.mapIndexed { i, item -> if (i == 0) item.copy(random = Random.nextBytes(16)) else item }
            }
            val result = issuance.validateMdoc(changed)

            result.report.decision shouldBe REJECTED
            result.checks.disclosedItems.first().digest.shouldBeInstanceOf<Failed>()
        }

        "an item supplied twice fails its structure" {
            val issuance = issuance()
            val result = issuance.validateMdoc(issuance.mdoc().mapItems { it + it.first() })

            result.report.decision shouldBe REJECTED
            result.checks.disclosedItems.last().structure.shouldBeInstanceOf<Failed>()
        }

        "a signature of another MSO fails the signature" {
            val issuance = issuance()
            val issuerSigned = issuance.mdoc()
            val other = issuance.mdoc()
            val forged = IssuerSigned.fromIssuerSignedItems(
                namespacedItems = issuerSigned.items(),
                issuerAuth = issuerSigned.issuerAuth.withSignatureOf(other.issuerAuth),
            )

            issuance.validateMdoc(forged).checks.issuerSignature.shouldBeInstanceOf<Failed>()
        }
    }
}

/**
 * This `COSE_Sign1` with the signature of [other], encoded by hand, as the message API only creates messages it signs
 * itself.
 */
private fun CoseSign1<CoseHeaderMdoc, MobileSecurityObject>.withSignatureOf(other: CoseSign1<*, *>) =
    CoseSign1<CoseHeaderMdoc, MobileSecurityObject>(
        byteArrayOf(0x84.toByte()) +
                coseCompliantSerializer.encodeToByteArray(ByteArraySerializer(), raw.plainProtectedHeader) +
                raw.unprotectedHeader.encoded +
                coseCompliantSerializer.encodeToByteArray(ByteArraySerializer(), raw.plainPayload.shouldNotBeNull()) +
                coseCompliantSerializer.encodeToByteArray(ByteArraySerializer(), other.raw.plainSignature)
    )

/** This encoded issuer-signed item with its keys in reverse order, as CBOR does not mandate an order. */
private fun ByteArray.inReversedKeyOrder(): ByteArray =
    cborMap(*CborRaw.deserialize(this).entries().asReversed().map { (key, value) -> key.encoded to value.encoded }
        .toTypedArray())
        .also { it.contentEquals(this) shouldBe false }

/**
 * This encoded issuer-signed item with the size of its map in two bytes instead of one: valid CBOR, but not its
 * preferred encoding (RFC 8949, 4.1).
 */
private fun ByteArray.withNonPreferredMapSize(): ByteArray {
    val size = CborRaw.deserialize(this).entries().size
    first() shouldBe cborHead(5, size.toULong()).single()
    return byteArrayOf(0xB8.toByte(), size.toByte()) + copyOfRange(1, this.size)
}

/** `IssuerSignedItemBytes`, the input of its digest (ISO/IEC 18013-5:2021, 9.1.2.5). */
private fun ByteStringWrapper<IssuerSignedItem>.itemBytes() =
    CborRaw.deserialize(serialized).embedded().encoded

