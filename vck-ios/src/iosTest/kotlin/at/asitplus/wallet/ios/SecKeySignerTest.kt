@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package at.asitplus.wallet.ios

import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.makeVerifier
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.internals.corecall
import at.asitplus.signum.internals.createCFDictionary
import at.asitplus.signum.internals.manage
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldNotThrowAny
import kotlinx.cinterop.memScoped
import platform.Security.SecKeyCreateRandomKey
import platform.Security.kSecAttrKeySizeInBits
import platform.Security.kSecAttrKeyType
import platform.Security.kSecAttrKeyTypeEC

val SecKeySignerTest by matrixSuite {

    test("signs with transient SecKey") {
        // Command-line iOS tests lack Keychain entitlements; the app tests permanent storage.
        val privateKey = memScoped {
            corecall {
                SecKeyCreateRandomKey(createCFDictionary {
                    kSecAttrKeyType mapsTo kSecAttrKeyTypeEC
                    kSecAttrKeySizeInBits mapsTo 256
                }, error)
            }.manage()
        }
        val signer = SignerAdapter.fromSecKey(privateKey.value, EcdsaAlgorithm.withSHA256).getOrThrow()
        val message = "SecKey-backed Signum signer".encodeToByteArray()

        val signature = signer.sign(message).signature

        shouldNotThrowAny { signer.makeVerifier().verify(message, signature) }
    }
}
