package at.asitplus.wallet.lib.openid

import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.jws.JwsHeaderIdentifierFun
import at.asitplus.wallet.lib.jws.JwsKeyReference

/**
 * References the key of a request object as [clientIdScheme] requires, to be used with the
 * [at.asitplus.wallet.lib.jws.JwsHeaderOpenId4VpRequest] header factory: the certificate chain for
 * [ClientIdScheme.CertificateHash] and [ClientIdScheme.CertificateSanDns], the verifier attestation and the key for
 * [ClientIdScheme.VerifierAttestation], the key itself otherwise.
 */
class JwsHeaderClientIdScheme(val clientIdScheme: ClientIdScheme) : JwsHeaderIdentifierFun {
    override suspend operator fun invoke(
        keyMaterial: KeyMaterial,
    ) = when (clientIdScheme) {
        is ClientIdScheme.CertificateHash -> JwsKeyReference.X5c(clientIdScheme.chain)
        is ClientIdScheme.CertificateSanDns -> JwsKeyReference.X5c(clientIdScheme.chain)
        is ClientIdScheme.VerifierAttestation -> JwsKeyReference.VerifierAttestation(
            attestation = clientIdScheme.attestationJwt.raw,
            jsonWebKey = keyMaterial.jsonWebKey,
        )

        else -> JwsKeyReference.Jwk(keyMaterial.jsonWebKey)
    }
}
