package at.asitplus.iso

import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.CoseSigner
import at.asitplus.signum.indispensable.cosef.toCoseAlgorithm
import at.asitplus.signum.indispensable.cosef.typed
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.sign.Signer

/**
 * A `COSE_Sign1` with a detached payload, signed with a new ephemeral key, typed with payload [P], e.g. to stand in
 * for an [IssuerSigned.issuerAuth] whose content a test does not look at.
 */
suspend inline fun <reified P> detachedCoseSign1(): CoseSign1<CoseHeaderLegacy, P> {
    val signer = Signer.Ephemeral {
        ec {
            curve = ECCurve.SECP_256_R_1
            digest = Digest.SHA256
        }
    }
    return CoseSigner(signer).sign1(
        header = CoseHeaderLegacy(algorithm = signer.signatureAlgorithm.toCoseAlgorithm()),
        payload = byteArrayOf(),
        detached = true,
    ).raw.typed<CoseHeaderLegacy, P>()
}
