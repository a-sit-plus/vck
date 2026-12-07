package at.asitplus.wallet.lib.openid

import at.asitplus.iso.CoseHeaderLegacy
import at.asitplus.signum.indispensable.asn1
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.cbor.CoseHeaderIdentifierFun

/**
 * Sets `x5chain` to the certificate chain of [clientIdScheme], e.g. for ISO mdoc reader authentication,
 * falling back to the certificate of the key material for schemes without a chain.
 */
class CoseHeaderClientIdScheme(val clientIdScheme: ClientIdScheme) : CoseHeaderIdentifierFun<KeyMaterial> {
    override suspend operator fun invoke(
        it: CoseHeaderLegacy,
        keyMaterial: KeyMaterial,
    ) = it.copy(
        certificateChain = when (clientIdScheme) {
            is ClientIdScheme.CertificateHash -> clientIdScheme.chain.map { it.asn1.toDer() }
            is ClientIdScheme.CertificateSanDns -> clientIdScheme.chain.map { it.asn1.toDer() }
            else -> keyMaterial.getCertificate()?.let { listOf(it.asn1.toDer()) }
        }
    )
}
