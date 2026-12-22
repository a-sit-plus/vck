package at.asitplus.wallet.lib.oidvci

import at.asitplus.KmmResult
import at.asitplus.openid.OidcUserInfoExtended
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.wallet.lib.agent.CredentialToBeIssued
import at.asitplus.wallet.lib.data.CredentialRepresentation
import at.asitplus.wallet.lib.data.CredentialScheme

/**
 * Provides the actual data of the user as a credential that shall be issued
 */
fun interface CredentialDataProviderFun {
    /**
     * Gets called with the user authorized, a resolved credential scheme, the holder key,
     * and the requested representation, see [CredentialDataProviderInput].
     */
    suspend operator fun invoke(
        input: CredentialDataProviderInput,
    ): KmmResult<CredentialToBeIssued>
}

/**
 * Input for [CredentialDataProviderFun] to resolve the actual data of the user:
 * @param userInfo user authenticated for this operation
 * @param subjectPublicKey the holder key that the credential shall be bound to, or `null` for a credential without a
 * holder key, which happens only if the [CredentialScheme.holderKeyBinding] of [credentialScheme] allows it. Pass it on
 * as [CredentialToBeIssued.subjectPublicKey]
 * @param credentialScheme requested credential scheme
 * @param credentialRepresentation requested representation
 */
data class CredentialDataProviderInput(
    val userInfo: OidcUserInfoExtended,
    val subjectPublicKey: PublicKey?,
    val credentialScheme: CredentialScheme,
    val credentialRepresentation: CredentialRepresentation,
)

