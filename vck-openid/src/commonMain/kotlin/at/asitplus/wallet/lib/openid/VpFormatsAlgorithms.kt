package at.asitplus.wallet.lib.openid

import at.asitplus.catchingUnwrapped
import at.asitplus.iso.CoseHeaderMdoc
import at.asitplus.iso.Document
import at.asitplus.openid.SupportedAlgorithmsContainerIso
import at.asitplus.openid.VpFormatsSupported
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.josef.JsonWebAlgorithm
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.toJwsAlgorithm
import at.asitplus.wallet.lib.agent.CreatePresentationResult
import at.asitplus.wallet.lib.agent.HolderKeyResolver
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.agent.SubjectCredentialStore.StoreEntry
import at.asitplus.wallet.lib.cbor.LegacyCoseHeaderAlgorithmExtractor
import at.asitplus.wallet.lib.cbor.publicKey
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import at.asitplus.wallet.lib.jws.decodeProtectedHeader
import at.asitplus.wallet.lib.validation.acceptsCose
import at.asitplus.wallet.lib.validation.acceptsJws

/*
 * Matching of what the holder presents against the `vp_formats_supported` of the verifier (OpenID4VP 1.0, Appendix B):
 * a format the verifier does not list is not accepted, and a listed format without algorithm values accepts any
 * algorithm. COSE values match by the rule of B.2.2, see `acceptsCose`.
 */

/**
 * Whether the verifier accepts the algorithms of [credential]: the one its issuer signed it with, and, if
 * [proofOfPossession] is required, the one its holder key, as [holderKeyResolver] resolves it, signs the presentation
 * JWT, the key binding JWT or the device signature with. A key-bound mdoc is always presented with a device signature.
 *
 * Accepts a holder key that can't be resolved, as presenting the credential fails anyway, with a better error.
 * Assumes the device signature names the polymorphic algorithm, as [LegacyCoseHeaderAlgorithmExtractor] does, which
 * B.2.2 lets a verifier listing the fully-specified one accept; [acceptsAlgorithmsOf] for the presentation checks the
 * algorithm actually used.
 */
internal suspend fun VpFormatsSupported.acceptsAlgorithmsOf(
    credential: StoreEntry,
    holderKeyResolver: HolderKeyResolver,
    proofOfPossession: Boolean,
): Boolean {
    val holderKey: suspend () -> KeyMaterial? = {
        credential.holderKey()?.let { holderKeyResolver.resolve(it).getOrNull() }
    }
    return when (credential) {
        is StoreEntry.Vc -> vcJwt?.let { formats ->
            formats.algorithms.acceptsJws(jwsAlgorithmOf(credential.vcSerialized)) &&
                    (!proofOfPossession || formats.algorithms.acceptsJwsOf(holderKey))
        } ?: false

        is StoreEntry.SdJwt -> dcSdJwt?.let { formats ->
            formats.sdJwtAlgorithms.acceptsJws(jwsAlgorithmOf(credential.vcSerialized.substringBefore("~"))) &&
                    (!proofOfPossession || formats.kbJwtAlgorithms.acceptsJwsOf(holderKey))
        } ?: false

        is StoreEntry.Iso -> msoMdoc?.let { formats ->
            formats.acceptsIssuerAuth(credential.issuerSigned.issuerAuth) &&
                    formats.deviceAuthAlgorithms.acceptsCoseOf(holderKey)
        } ?: false
    }
}

/**
 * Whether the verifier accepts the algorithms [presentation] is signed with: those of the issuer signatures, and those
 * of the proofs of possession, i.e. the presentation JWT, the key binding JWT and the device signatures.
 */
internal fun VpFormatsSupported.acceptsAlgorithmsOf(presentation: CreatePresentationResult): Boolean =
    when (presentation) {
        is CreatePresentationResult.VcJws -> vcJwt?.let { formats ->
            formats.algorithms.acceptsJws(jwsAlgorithmOf(presentation.serialized))
        } ?: false

        is CreatePresentationResult.VpJws -> vcJwt?.let { formats ->
            formats.algorithms.acceptsJws(presentation.jwsSigned.header.algorithm) &&
                    presentation.jwsSigned.payload.vp.verifiableCredential.all {
                        formats.algorithms.acceptsJws(jwsAlgorithmOf(it))
                    }
        } ?: false

        is CreatePresentationResult.SdJwt -> dcSdJwt?.let { formats ->
            formats.sdJwtAlgorithms.acceptsJws(jwsAlgorithmOf(presentation.sdJwt.jws)) &&
                    (presentation.sdJwt.keyBindingJws?.let { formats.kbJwtAlgorithms.acceptsJws(it.header.algorithm) }
                        ?: true)
        } ?: false

        is CreatePresentationResult.DeviceResponse -> msoMdoc?.let { formats ->
            presentation.deviceResponse.documents.orEmpty().all { document ->
                formats.acceptsIssuerAuth(document.issuerSigned.issuerAuth) && formats.acceptsDeviceAuth(document)
            }
        } ?: false
    }

private fun SupportedAlgorithmsContainerIso.acceptsIssuerAuth(issuerAuth: CoseSign1<CoseHeaderMdoc, *>): Boolean =
    issuerAuthAlgorithms.acceptsCose(issuerAuth.header.algorithm, issuerAuth.header.publicKeyOrNull())

/** A document without device authentication, i.e. of a non-key-bound mdoc, uses no algorithm to accept. */
private fun SupportedAlgorithmsContainerIso.acceptsDeviceAuth(document: Document): Boolean {
    val deviceAuth = document.deviceSigned?.deviceAuth ?: return true
    val deviceKey = document.issuerSigned.issuerAuth.payload?.deviceKeyInfo?.deviceKey
        ?.let { catchingUnwrapped { it.toPublicKey() }.getOrNull() }
    val deviceSignature = deviceAuth.deviceSignature
    val deviceMac = deviceAuth.deviceMac
    return when {
        deviceSignature != null -> deviceAuthAlgorithms.acceptsCose(deviceSignature.header.algorithm, deviceKey)
        deviceMac != null -> deviceAuthAlgorithms.acceptsCose(deviceMac.header.algorithm, null)
        else -> deviceAuthAlgorithms == null
    }
}

private fun CoseHeaderMdoc.publicKeyOrNull(): PublicKey? =
    publicKey?.let { catchingUnwrapped { it.toPublicKey() }.getOrNull() }

/** The algorithm in the protected header of the JWS [compact], or `null` if it can't be read. */
private fun jwsAlgorithmOf(compact: String): JwsAlgorithm? =
    catchingUnwrapped { JwsCompact.Raw(compact) }.getOrNull()?.let { jwsAlgorithmOf(it) }

private fun jwsAlgorithmOf(jws: JwsCompact.Raw): JwsAlgorithm? =
    catchingUnwrapped { jws.decodeProtectedHeader<JwsHeaderRfc7515>().algorithm }.getOrNull()

private suspend fun Collection<JsonWebAlgorithm>?.acceptsJwsOf(holderKey: suspend () -> KeyMaterial?): Boolean =
    this == null || holderKey()?.let { key ->
        acceptsJws(catchingUnwrapped { key.signatureAlgorithm.toJwsAlgorithm() }.getOrNull())
    } ?: true

private suspend fun Collection<CoseAlgorithm>?.acceptsCoseOf(holderKey: suspend () -> KeyMaterial?): Boolean =
    this == null || holderKey()?.let { key ->
        acceptsCose(catchingUnwrapped { LegacyCoseHeaderAlgorithmExtractor(key) }.getOrNull(), key.publicKey)
    } ?: true
