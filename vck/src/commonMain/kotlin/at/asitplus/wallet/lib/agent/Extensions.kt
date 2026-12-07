package at.asitplus.wallet.lib.agent

import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.iso.CoseHeaderLegacy
import at.asitplus.iso.DeviceAuthentication
import at.asitplus.iso.IssuerSignedItem
import at.asitplus.iso.SessionTranscript
import at.asitplus.openid.Base64URLTransactionDataSerializer
import at.asitplus.openid.TransactionDataBase64Url
import at.asitplus.openid.digest
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.wallet.lib.cbor.SignCoseDetachedFun
import at.asitplus.wallet.lib.data.SdJwtConstants
import io.ktor.util.*
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.encodeToByteArray

internal suspend fun List<TransactionDataBase64Url>.hash(digest: Digest?): List<ByteArray> =
    map { transactionData -> transactionData.digest(digest ?: Digest.SHA256) }

internal fun getCommonHashesAlgorithms(transactionData: List<TransactionDataBase64Url>?): Set<String>? {
    val listOfSets = transactionData?.map {
        joseCompliantSerializer.decodeFromJsonElement(
            Base64URLTransactionDataSerializer,
            it
        ).transactionDataHashAlgorithms
    }
    return if (listOfSets == null || listOfSets.any { it == null }) {
        null
    } else {
        listOfSets.filterNotNull()
            .reduceOrNull { acc, set -> acc intersect set }
            ?.takeIf { it.isNotEmpty() }
    }
}

@Throws(IllegalArgumentException::class)
fun Digest.toIanaName(): String =
    when (this) {
        Digest.SHA256 -> SdJwtConstants.SHA_256
        Digest.SHA384 -> SdJwtConstants.SHA_384
        Digest.SHA512 -> SdJwtConstants.SHA_512
        else -> throw IllegalArgumentException("$this not supported")
    }

// see https://www.iana.org/assignments/named-information/named-information.xhtml
@Throws(IllegalArgumentException::class)
internal fun String?.toDigest(): Digest? =
    when (this?.toLowerCasePreservingASCIIRules()) {
        SdJwtConstants.SHA_256 -> Digest.SHA256
        SdJwtConstants.SHA_384 -> Digest.SHA384
        SdJwtConstants.SHA_512 -> Digest.SHA512
        null -> null
        else -> throw Exception("Unsupported digest name $this")
    }


/**
 * Returns a single [IssuerSignedItem] for the specified [namespace] and [attributeName],
 * wrapped in a [KmmResult]. Fails with [IllegalArgumentException] if the item is missing.
 */
fun SubjectCredentialStore.StoreEntry.Iso.discloseItem(
    namespace: String,
    attributeName: String
): KmmResult<IssuerSignedItem> = discloseIssuedItem(namespace, attributeName).map { it.value }

/**
 * Returns a single [IssuerSignedItem] for the specified [namespace] and [attributeName] with the bytes it was issued
 * with, which its digest in the MSO is over (ISO/IEC 18013-5:2021, 9.1.2.5), to disclose it in a presentation,
 * wrapped in a [KmmResult]. Fails with [IllegalArgumentException] if the item is missing.
 */
fun SubjectCredentialStore.StoreEntry.Iso.discloseIssuedItem(
    namespace: String,
    attributeName: String
): KmmResult<ByteStringWrapper<IssuerSignedItem>> = catching {
    issuerSigned.namespaces?.get(namespace)
        ?.entries?.find { it.value.elementIdentifier == attributeName }
        ?: throw IllegalArgumentException("Attribute not available in credential: $['$namespace']['$attributeName']")
}


/**
 * Encodes and signs an ISO 18013-5 [DeviceAuthentication] payload.
 *
 * @param input The device signature input parameters.
 * @param sessionTranscript The session transcript for the current transaction.
 * @return A [KmmResult] with the [ByteArray] payload, or a failure if encoding or signing fails.
 */
fun calculateIsoDeviceAuthenticationBytes(
    input: IsoDeviceSignatureInput,
    sessionTranscript: SessionTranscript,
): KmmResult<ByteArray> = catching {
    val deviceAuthentication = DeviceAuthentication(
        type = DeviceAuthentication.TYPE,
        sessionTranscript = sessionTranscript,
        docType = input.docType,
        namespaces = input.deviceNameSpaceBytes
    )
    CborRaw.deserialize(coseCompliantSerializer.encodeToByteArray(deviceAuthentication)).embedded().encoded
}

/**
 * Signs the pre-encoded [DeviceAuthentication] payload using COSE detached signature.
 *
 * @param deviceAuthenticationBytes The encoded CBOR bytes of the [DeviceAuthentication] structure.
 * @param signDeviceAuthDetached Callback function that performs the COSE signature over the payload.
 * @return A [KmmResult] containing the signed [CoseSign1] structure, or a failure if signing fails.
 */
suspend fun calculateIsoDeviceSignature(
    deviceAuthenticationBytes: ByteArray,
    signDeviceAuthDetached: SignCoseDetachedFun<ByteArray>
) = signDeviceAuthDetached(
    header = null,
    unprotectedLabels = setOf(),
    payload = deviceAuthenticationBytes,
    serializer = ByteArraySerializer()
)
