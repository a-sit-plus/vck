package at.asitplus.wallet.lib.agent.validation.relyingParty

import at.asitplus.etsi.relyingParty.WrpPayload
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.wallet.lib.agent.validation.relyingParty.registrationCertificate.WrpCredentialRequest
import at.asitplus.wallet.lib.cbor.CoseHeaderWrprc
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515

data class WrpRequestData(
    val clientId: String? = null,
    val accessCertificate: WrpAccessCertificate,
    val registrationCertificate: Map<WrpRegistrationCertificate, List<WrpCredentialRequest>>
)

sealed interface WrpRegistrationCertificate {
    val payload: WrpPayload

    data class WrpJwtRegistrationCertificate(
        val jwsTyped: JwsCompact<JwsHeaderRfc7515, WrpPayload>,
        override val payload: WrpPayload = jwsTyped.payload
    ) : WrpRegistrationCertificate

    data class WrpCwtRegistrationCertificate(
        val cose: CoseSign1<CoseHeaderWrprc, ByteArray>,
        override val payload: WrpPayload
    ) : WrpRegistrationCertificate
}

data class WrpAccessCertificate(
    val certificateChain: CertificateChain? = null,
)