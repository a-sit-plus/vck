package at.asitplus.wallet.lib.agent

import at.asitplus.catchingUnwrapped
import at.asitplus.iso.MobileSecurityObject
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.wallet.lib.data.VerifiableCredentialJws
import at.asitplus.wallet.lib.data.VerifiableCredentialSdJwt
import at.asitplus.wallet.lib.jws.ConfirmationClaim

/** Whether a `cnf` is present, which SD-JWT VC, 2.2.2.3 requires if cryptographic key binding is supported. */
internal fun VerifiableCredentialSdJwt.isHolderBound(): Boolean = confirmationClaim != null

/** The key in `cnf` (SD-JWT VC, 2.2.2.3), if given by value (`jwk`). */
internal fun VerifiableCredentialSdJwt.holderKey(): PublicKey? = confirmationClaim.holderKey()

/**
 * Whether a `deviceKeyInfo` is present, i.e. whether this is a key-bound mdoc (ISO/IEC FDIS 18013-5:2026, 11.4.2). Every
 * mdoc of an EUDI Wallet is one (ETSI TS 119 472-1, EAA-6.5-01).
 */
internal fun MobileSecurityObject.isHolderBound(): Boolean = deviceKeyInfo != null

/** The `deviceKey` of the MSO, see [isHolderBound]. */
internal fun MobileSecurityObject.holderKey(): PublicKey? =
    deviceKeyInfo?.deviceKey?.let { catchingUnwrapped { it.toPublicKey() }.getOrNull() }

/**
 * Whether `sub` is a `did:key`, VC-K's convention for binding a VC-JWT to a key: VCDM 1.1 defines `sub` as the `id` of
 * the `credentialSubject` and no key binding, and only a `did:key` lets the key be derived from it. Any other `sub` is
 * not a key binding.
 */
internal fun VerifiableCredentialJws.isHolderBound(): Boolean = subject?.startsWith(DID_KEY_PREFIX) == true

/** The key of the `did:key` in `sub`, see [isHolderBound]. */
internal fun VerifiableCredentialJws.holderKey(): PublicKey? =
    subject?.takeIf { it.startsWith(DID_KEY_PREFIX) }
        ?.let { catchingUnwrapped { PublicKey.fromDid(it) }.getOrNull() }

private fun ConfirmationClaim?.holderKey(): PublicKey? = this?.jsonWebKey?.let { catchingUnwrapped { it.toPublicKey() }.getOrNull() }

private const val DID_KEY_PREFIX = "did:key:"
