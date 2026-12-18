package at.asitplus.wallet.lib.etsi

import at.asitplus.etsi.ListOfTrustedEntities
import at.asitplus.openid.truncateToSeconds
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.io.Base64UrlStrict
import at.asitplus.signum.indispensable.josef.toJwsAlgorithm
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.pki.RelativeDistinguishedName
import at.asitplus.signum.indispensable.pki.TbsCertificate
import at.asitplus.signum.indispensable.pki.attributes.CommonName
import at.asitplus.signum.indispensable.pki.attributes.Country
import at.asitplus.signum.indispensable.pki.attributes.Organization
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.agent.KeyWithFixedCert
import at.asitplus.wallet.lib.agent.TrustedCertificates
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import at.asitplus.wallet.lib.jws.jwsCompactSignedByHand
import at.asitplus.wallet.lib.jws.toJsonObject
import at.asitplus.wallet.lib.validation.TimelinessException
import com.ionspin.kotlin.bignum.integer.BigInteger
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant

val VerifyLoTETest by matrixSuite {

    // A list as the Commission publishes it is verified in VerifyLoTEPublishedListTest, which loads it from a file
    "generated list" - {
        "signed by the pinned operator is verified" {
            val operator = operatorKey()

            val lote = verifier(operator).invoke(sign(operator, payload()), null).getOrThrow()

            lote.listAndSchemeInformation.shouldNotBeNull().schemeOperatorName.first().value shouldBe OPERATOR
        }

        "signed by another key is rejected" {
            verifier(operatorKey()).invoke(sign(operatorKey(), payload()), null).isFailure shouldBe true
        }

        "whose payload was replaced is rejected" {
            val operator = operatorKey()
            val signed = sign(operator, payload(sequenceNumber = 2)).split(".")
            val replaced = sign(operator, payload(sequenceNumber = 3)).split(".")
            val tampered = listOf(signed[0], replaced[1], signed[2]).joinToString(".")

            verifier(operator).invoke(tampered, null).isFailure shouldBe true
        }

        "signed by a certificate for another organization is rejected" {
            val operator = operatorKey(organization = "Someone Else")

            verifier(operator).invoke(sign(operator, payload()), null)
                .exceptionOrNull().shouldNotBeNull().message.shouldNotBeNull() shouldContain "SchemeOperatorName"
        }

        "whose NextUpdate is in the past is rejected as expired" {
            val operator = operatorKey()
            val nextUpdate = Clock.System.now() - 1.days

            verifier(operator).invoke(sign(operator, payload(nextUpdate = nextUpdate)), null)
                .exceptionOrNull().shouldBeInstanceOf<TimelinessException>()
        }

        "that is closed, i.e. has no NextUpdate, is verified" {
            val operator = operatorKey()

            verifier(operator).invoke(sign(operator, payload(nextUpdate = null)), null).isSuccess shouldBe true
        }

        "with the sequence number of the list in force is verified" {
            val operator = operatorKey()
            val inForce = verifiedList(operator, sequenceNumber = 2)

            verifier(operator).invoke(sign(operator, payload(sequenceNumber = 2)), inForce).isSuccess shouldBe true
        }

        "with a lower sequence number than the list in force is rejected" {
            val operator = operatorKey()
            val inForce = verifiedList(operator, sequenceNumber = 2)

            verifier(operator).invoke(sign(operator, payload(sequenceNumber = 1)), inForce)
                .exceptionOrNull().shouldNotBeNull().message.shouldNotBeNull() shouldContain "LoTESequenceNumber"
        }

        "with x5t#o marked critical is verified" {
            val operator = operatorKey()
            val signed = sign(operator, payload(), crit = listOf("x5t#o"), additionalMembers = x5tO(operator))

            val result = verifier(operator).invoke(signed, null)

            result.isSuccess shouldBe true
        }

        "with a header member marked critical that is not processed is rejected" {
            val operator = operatorKey()
            val critical = "urn:example:critical"
            val signed = sign(
                operator,
                payload(),
                crit = listOf("x5t#o", critical),
                additionalMembers = x5tO(operator) + (critical to JsonPrimitive("value")),
            )

            val result = verifier(operator).invoke(signed, null)

            result.exceptionOrNull().shouldNotBeNull().message.shouldNotBeNull() shouldContain
                    "Unprocessed critical header"
        }

        "compared to a list in force of another type is rejected" {
            val operator = operatorKey()
            val inForce = verifiedList(operator, sequenceNumber = 1, loteType = LoteProfile.WALLET.loteType)

            verifier(operator).invoke(sign(operator, payload(sequenceNumber = 2)), inForce)
                .exceptionOrNull().shouldNotBeNull().message.shouldNotBeNull() shouldContain "type"
        }
    }
}

private const val OPERATOR = "Test Scheme Operator"

private suspend fun verifier(operator: KeyMaterial) =
    VerifyLoTE(trustedSigners = TrustedCertificates { setOf(operator.getCertificate()!!) })

private suspend fun verifiedList(
    operator: KeyMaterial,
    sequenceNumber: Int,
    loteType: String = LoteProfile.PID.loteType,
): ListOfTrustedEntities = verifier(operator)
    .invoke(sign(operator, payload(sequenceNumber = sequenceNumber, loteType = loteType)), null)
    .getOrThrow()

/** A key with a self-signed certificate for `C=EU, O=[organization]`, as a scheme operator seals its lists with. */
private suspend fun operatorKey(organization: String = OPERATOR): KeyMaterial {
    val key = EphemeralKeyWithoutCert()
    val notBefore = Clock.System.now().truncateToSeconds()
    val name = Name(
        listOf(
            RelativeDistinguishedName(Country("EU")),
            RelativeDistinguishedName(Organization(organization)),
            RelativeDistinguishedName(CommonName("Seal ${Random.nextInt()}")),
        )
    )
    val tbsCertificate = TbsCertificate(
        serialNumber = BigInteger.fromLong(Random.nextLong(1, Long.MAX_VALUE)),
        signatureAlgorithm = key.signatureAlgorithm,
        issuerName = name,
        validFrom = notBefore,
        validUntil = notBefore + 1.days,
        subjectName = name,
        publicKey = key.publicKey,
    )
    val signature = key.sign(tbsCertificate.asn1.toDer()).signature
    return KeyWithFixedCert(key, Certificate(tbsCertificate, signature))
}

/**
 * Seals [payload] with [operator] in a compact JWS, signed by hand to sign [payload] byte for byte, and to set a `crit`
 * header, which the JWS signer refuses unless it processes the members named in it.
 */
private suspend fun sign(
    operator: KeyMaterial,
    payload: String,
    crit: List<String>? = null,
    additionalMembers: Map<String, JsonElement> = emptyMap(),
): String {
    val header = JwsHeaderRfc7515(
        algorithm = operator.signatureAlgorithm.toJwsAlgorithm(),
        certificateChain = listOf(operator.getCertificate()!!.asn1.toDer()),
        crit = crit,
    ).toJsonObject()
    return jwsCompactSignedByHand(
        header = JsonObject(header + additionalMembers),
        payload = payload.encodeToByteArray(),
        signer = operator,
    ).toString()
}

/** The `x5t#o` header member of a JAdES signature (ETSI TS 119 182-1, 5.2.2.2) for the certificate of [operator]. */
private suspend fun x5tO(operator: KeyMaterial): Map<String, JsonElement> = mapOf(
    "x5t#o" to buildJsonObject {
        put("digAlg", "S512")
        put("digVal", Digest.SHA512.digest(operator.getCertificate()!!.asn1.toDer()).encodeToString(Base64UrlStrict))
    }
)

private fun payload(
    sequenceNumber: Int = 1,
    nextUpdate: Instant? = Clock.System.now() + 1.days,
    loteType: String = LoteProfile.PID.loteType,
): String {
    val issued = Clock.System.now().truncateToSeconds()
    val next = nextUpdate?.let { "\"${it.truncateToSeconds()}\"" } ?: "null"
    return """
        {"LoTE": {"ListAndSchemeInformation": {
            "LoTEVersionIdentifier": 1,
            "LoTESequenceNumber": $sequenceNumber,
            "LoTEType": "$loteType",
            "SchemeOperatorName": [{"lang": "en", "value": "$OPERATOR"}],
            "SchemeTerritory": "EU",
            "ListIssueDateTime": "$issued",
            "NextUpdate": $next
        }}}
    """.trimIndent()
}
