@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package at.asitplus.wallet.ios

import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.signum.dsl.UnlockPromptConfiguration
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.agree.KeyAgreementPublicValue
import at.asitplus.signum.indispensable.secKeyAlgorithmPreHashed
import at.asitplus.signum.indispensable.sign.ECDSASigner
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.RSASigner
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaPublicKey
import at.asitplus.signum.indispensable.sign.RsaSignature
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureInput
import at.asitplus.signum.indispensable.sign.SignatureResult
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.UnlockFailed
import at.asitplus.signum.indispensable.toPublicKey
import at.asitplus.signum.internals.CoreFoundationException
import at.asitplus.signum.internals.OwnedCFValue
import at.asitplus.signum.internals.corecall
import at.asitplus.signum.internals.createCFDictionary
import at.asitplus.signum.internals.manage
import at.asitplus.signum.internals.takeFromCF
import at.asitplus.signum.internals.toByteArray
import at.asitplus.signum.internals.toNSData
import at.asitplus.signum.supreme.CFCryptoOperationFailed
import kotlinx.cinterop.COpaquePointerVar
import kotlinx.cinterop.CPointerVarOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.allocArray
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.set
import kotlinx.cinterop.value
import platform.CoreFoundation.CFArrayCreate
import platform.CoreFoundation.CFRelease
import platform.CoreFoundation.kCFTypeArrayCallBacks
import platform.Foundation.NSData
import platform.LocalAuthentication.LAErrorAuthenticationFailed
import platform.LocalAuthentication.LAErrorBiometryLockout
import platform.LocalAuthentication.LAErrorDomain
import platform.LocalAuthentication.LAErrorUserCancel
import platform.LocalAuthentication.LAContext
import platform.Security.SecKeyCopyPublicKey
import platform.Security.SecKeyCreateSignature
import platform.Security.SecKeyIsAlgorithmSupported
import platform.Security.SecKeyRef
import platform.Security.SecItemCopyMatching
import platform.Security.errSecAuthFailed
import platform.Security.errSecItemNotFound
import platform.Security.errSecParam
import platform.Security.errSecSuccess
import platform.Security.errSecUserCanceled
import platform.Security.kSecClass
import platform.Security.kSecClassKey
import platform.Security.kSecMatchItemList
import platform.Security.kSecKeyOperationTypeSign
import platform.Security.kSecReturnRef
import platform.Security.kSecUseAuthenticationContext
import platform.Security.kSecUseAuthenticationUI
import platform.Security.kSecUseAuthenticationUIAllow

object SignerAdapter {

    @Suppress("UNCHECKED_CAST")
    fun fromSecKey(privateKey: SecKeyRef?, algorithm: SignatureAlgorithm): KmmResult<Signer> =
        fromSecKey(
            privateKey,
            algorithm,
            UnlockPromptConfiguration.defaultMessage,
            UnlockPromptConfiguration.defaultCancelText,
        )

    @Suppress("UNCHECKED_CAST")
    fun fromSecKey(
        privateKey: SecKeyRef?,
        algorithm: SignatureAlgorithm,
        unlockMessage: String,
        cancelMessage: String,
    ): KmmResult<Signer> = catching {
        val key = requireNotNull(privateKey) { "privateKey must not be null" }
        require(SecKeyIsAlgorithmSupported(key, kSecKeyOperationTypeSign, algorithm.secKeyAlgorithmPreHashed)) {
            "SecKey does not support $algorithm"
        }
        val retainedKey = key.manage()

        when (val publicKey = corecall { SecKeyCopyPublicKey(key) }.use { it.toPublicKey() }) {
            is EcdsaPublicKey -> {
                val ecAlgorithm = algorithm as? EcdsaAlgorithm
                    ?: throw IllegalArgumentException("EC SecKey requires an ECDSA algorithm")
                require(ecAlgorithm.matchesRequiredCurve(publicKey.curve)) { "ECDSA curve does not match SecKey" }
                SecKeySigner.EC(retainedKey, publicKey, ecAlgorithm, unlockMessage, cancelMessage)
            }
            is RsaPublicKey -> SecKeySigner.RSA(
                retainedKey,
                publicKey,
                algorithm as? RsaAlgorithm
                    ?: throw IllegalArgumentException("RSA SecKey requires an RSA algorithm"),
                unlockMessage,
                cancelMessage,
            )
            else -> throw IllegalArgumentException("SecKey has an unsupported key type")
        }
    }
}

/** Releases this reference after [block], even if the garbage collector is late. */
private inline fun <T> SecKeyRef.use(block: (SecKeyRef) -> T): T = try {
    block(this)
} finally {
    CFRelease(this)
}

private sealed class SecKeySigner(
    protected val privateKey: OwnedCFValue<SecKeyRef>,
    private val unlockMessage: String,
    private val cancelMessage: String,
) : Signer {
    final override val mayRequireUserUnlock = true

    /** A cancelled or failed unlock is a [SignatureResult.Failure], every other failure throws, as in Signum. */
    final override suspend fun sign(data: SignatureInput): SignatureResult<*> = SignatureResult.make {
        parseSignature(mappingUnlockFailures { createSignature(data) })
    }

    protected abstract fun parseSignature(signatureBytes: ByteArray): Signature

    private suspend fun createSignature(data: SignatureInput): ByteArray {
        val digest = data.convertTo(signatureAlgorithm.preHashedSignatureFormat).data.single().toNSData()
        return memScoped {
            val item = alloc<CPointerVarOf<SecKeyRef>>()
            val itemListValues = allocArray<COpaquePointerVar>(1).also { it[0] = privateKey.value.reinterpret() }
            val itemList = CFArrayCreate(null, itemListValues, 1, kCFTypeArrayCallBacks.ptr)!!
                .also { defer { CFRelease(it) } }
            val context = LAContext().apply {
                localizedReason = unlockMessage
                localizedCancelTitle = cancelMessage
            }
            val query = createCFDictionary {
                kSecClass mapsTo kSecClassKey
                kSecMatchItemList mapsTo itemList
                kSecReturnRef mapsTo true
                kSecUseAuthenticationContext mapsTo context
                kSecUseAuthenticationUI mapsTo kSecUseAuthenticationUIAllow
            }
            val signingKey: SecKeyRef = when (val status = SecItemCopyMatching(query, item.ptr.reinterpret())) {
                errSecSuccess -> requireNotNull(item.value)
                    .also { defer { CFRelease(it) } }
                errSecItemNotFound, errSecParam -> privateKey.value // transient SecKey
                else -> throw CFCryptoOperationFailed("retrieve private key", status)
            }
            corecall {
                SecKeyCreateSignature(signingKey, signatureAlgorithm.secKeyAlgorithmPreHashed, digest.giveToCF(), error)
            }.takeFromCF<NSData>().toByteArray()
        }
    }

    private inline fun <T> mappingUnlockFailures(block: () -> T): T = try {
        block()
    } catch (exception: CoreFoundationException) {
        throw if (exception.nsError.domain == LAErrorDomain && when (exception.nsError.code) {
                LAErrorUserCancel, LAErrorAuthenticationFailed, LAErrorBiometryLockout -> true
                else -> false
            }) UnlockFailed(exception.nsError.localizedDescription, exception) else exception
    } catch (exception: CFCryptoOperationFailed) {
        throw if (exception.osStatus == errSecUserCanceled || exception.osStatus == errSecAuthFailed)
            UnlockFailed(exception.message, exception) else exception
    }

    class EC(
        privateKey: OwnedCFValue<SecKeyRef>,
        override val publicKey: EcdsaPublicKey,
        override val signatureAlgorithm: EcdsaAlgorithm,
        unlockMessage: String,
        cancelMessage: String,
    ) : SecKeySigner(privateKey, unlockMessage, cancelMessage), ECDSASigner {
        override fun parseSignature(signatureBytes: ByteArray) =
            EcdsaSignature.fromRawSignatureValue(signatureBytes).withCurve(publicKey.curve)

        override suspend fun keyAgreement(publicValue: KeyAgreementPublicValue.ECDH): ByteArray =
            throw UnsupportedOperationException("SecKeySigner only supports signing")
    }

    class RSA(
        privateKey: OwnedCFValue<SecKeyRef>,
        override val publicKey: RsaPublicKey,
        override val signatureAlgorithm: RsaAlgorithm,
        unlockMessage: String,
        cancelMessage: String,
    ) : SecKeySigner(privateKey, unlockMessage, cancelMessage), RSASigner {
        override fun parseSignature(signatureBytes: ByteArray) =
            RsaSignature.fromRawSignatureValue(signatureBytes)
    }
}
