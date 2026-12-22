package at.asitplus.wallet.lib.agent

import at.asitplus.KmmResult
import at.asitplus.iso.IssuerSigned
import at.asitplus.openid.OidcUserInfoExtended
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.wallet.lib.data.CredentialScheme
import at.asitplus.wallet.lib.data.IsoMdocCredentialScheme
import at.asitplus.wallet.lib.data.SdJwtCredentialScheme
import at.asitplus.wallet.lib.data.VcJwtCredentialScheme
import at.asitplus.wallet.lib.data.VerifiableCredential
import at.asitplus.wallet.lib.data.VerifiableCredentialJws
import at.asitplus.wallet.lib.data.VerifiableCredentialSdJwt
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.agents.ReferencedTokenIssuer
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import at.asitplus.wallet.lib.jws.SdJwtSigned


/**
 * Summarizes operations for an Issuer in the sense of the [W3C VC Data Model](https://w3c.github.io/vc-data-model/).
 *
 * It can issue Verifiable Credentials, revoke credentials and build a revocation list.
 */
interface Issuer : ReferencedTokenIssuer<CredentialToBeIssued, KmmResult<Issuer.IssuedCredential>> {

    /**
     * A credential issued by an [Issuer], in a specific format
     */
    sealed class IssuedCredential {
        abstract val scheme: CredentialScheme

        /** The holder key the credential is bound to, `null` if it is bound to none. */
        abstract val subjectPublicKey: PublicKey?
        abstract val userInfo: OidcUserInfoExtended

        /**
         * Issued credential in W3C Verifiable Credentials JWT representation
         */
        data class VcJwt(
            val vc: VerifiableCredential,
            val signedVcJws: JwsCompact<JwsHeaderRfc7515, VerifiableCredentialJws>,
            override val scheme: VcJwtCredentialScheme,
            override val subjectPublicKey: PublicKey?,
            override val userInfo: OidcUserInfoExtended,
        ) : IssuedCredential()

        /**
         * Issued credential in SD-JWT representation
         */
        data class VcSdJwt(
            val sdJwtVc: VerifiableCredentialSdJwt,
            val signedSdJwtVc: SdJwtSigned,
            override val scheme: SdJwtCredentialScheme,
            override val subjectPublicKey: PublicKey?,
            override val userInfo: OidcUserInfoExtended,
        ) : IssuedCredential()

        /**
         * Issued credential in ISO 18013-5 format
         */
        data class Iso(
            val issuerSigned: IssuerSigned,
            override val scheme: IsoMdocCredentialScheme,
            override val subjectPublicKey: PublicKey?,
            override val userInfo: OidcUserInfoExtended,
        ) : IssuedCredential()
    }

    override suspend fun issueToken(tokenRequest: CredentialToBeIssued) =
        issueCredential(credential = tokenRequest)

    /**
     * The public key for this agent, i.e. the public part of the key that signs issued credentials.
     */
    val keyMaterial: KeyMaterial

    /**
     * The cryptographic algorithms supported by this issuer, i.e. the ones from its cryptographic service,
     * used to sign credentials.
     */
    val cryptoAlgorithms: Set<SignatureAlgorithm>

    /**
     * Wraps the credential-to-be-issued in [credential] into a single instance of [IssuedCredential],
     * according to the representation, i.e. it essentially signs the credential with the issuer key.
     */
    suspend fun issueCredential(credential: CredentialToBeIssued): KmmResult<IssuedCredential>

}

fun Issuer.IssuedCredential.toStoreCredentialInput() = when (this) {
    is Issuer.IssuedCredential.Iso -> Holder.StoreCredentialInput.Iso(issuerSigned, scheme)
    is Issuer.IssuedCredential.VcSdJwt -> Holder.StoreCredentialInput.SdJwt(signedSdJwtVc, signedSdJwtVc.serialize(), scheme)
    is Issuer.IssuedCredential.VcJwt -> Holder.StoreCredentialInput.Vc(signedVcJws, signedVcJws.toString(), scheme)
}