package at.asitplus.wallet.lib.validation

import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.es256Key
import io.kotest.matchers.shouldBe

val AlgorithmValuesTest by matrixSuite {

    "JWS algorithm values match exactly (OpenID4VP 1.0, B.3.4)" {
        val listed = setOf(JwsAlgorithm.Signature.ES256)

        listed.acceptsJws(JwsAlgorithm.Signature.ES256) shouldBe true
        listed.acceptsJws(JwsAlgorithm.Signature.ES384) shouldBe false
        listed.acceptsJws(null) shouldBe false
        emptySet<JwsAlgorithm>().acceptsJws(JwsAlgorithm.Signature.ES256) shouldBe false
    }

    "absent algorithm values restrict nothing" {
        val p256Key = EphemeralKeyWithoutCert(es256Key).publicKey
        val absentJws: Set<JwsAlgorithm>? = null
        val absentCose: Set<CoseAlgorithm>? = null

        absentJws.acceptsJws(JwsAlgorithm.Signature.ES384) shouldBe true
        absentCose.acceptsCose(CoseAlgorithm.Signature.ES384, p256Key) shouldBe true
    }

    "a listed fully-specified COSE value matches the polymorphic one for the curve of the key (OpenID4VP 1.0, B.2.2)" {
        val p256Key = EphemeralKeyWithoutCert(es256Key).publicKey
        val p384Key = EphemeralKeyWithoutCert(configure = {
            ec {
                curve = ECCurve.SECP_384_R_1
                digest = Digest.SHA384
            }
        }).publicKey

        setOf(CoseAlgorithm.Signature.ES256).acceptsCose(CoseAlgorithm.Signature.ES256, p256Key) shouldBe true
        setOf(CoseAlgorithm.Signature.ESP256).acceptsCose(CoseAlgorithm.Signature.ES256, p256Key) shouldBe true
        setOf(CoseAlgorithm.Signature.ESP256).acceptsCose(CoseAlgorithm.Signature.ESP256, p256Key) shouldBe true
        setOf(CoseAlgorithm.Signature.ESP384).acceptsCose(CoseAlgorithm.Signature.ES384, p384Key) shouldBe true
        // not for another curve, without a key to tell the curve, or the other way round
        setOf(CoseAlgorithm.Signature.ESP256).acceptsCose(CoseAlgorithm.Signature.ES256, p384Key) shouldBe false
        setOf(CoseAlgorithm.Signature.ESP256).acceptsCose(CoseAlgorithm.Signature.ES256, null) shouldBe false
        setOf(CoseAlgorithm.Signature.ES256).acceptsCose(CoseAlgorithm.Signature.ESP256, p256Key) shouldBe false
        setOf(CoseAlgorithm.Signature.ESP384).acceptsCose(CoseAlgorithm.Signature.ES256, p256Key) shouldBe false
        setOf(CoseAlgorithm.Signature.ES256).acceptsCose(null, p256Key) shouldBe false
    }
}
