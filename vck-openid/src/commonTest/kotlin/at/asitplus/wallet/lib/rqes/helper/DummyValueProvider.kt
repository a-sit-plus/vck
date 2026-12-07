package at.asitplus.wallet.lib.rqes.helper

import at.asitplus.csc.api.CredentialInfo
import at.asitplus.csc.api.collection_entries.AuthParameters
import at.asitplus.csc.api.collection_entries.CertificateParameters
import at.asitplus.csc.api.collection_entries.CertificateParameters.CertStatus
import at.asitplus.csc.api.collection_entries.CertificateParameters.CertStatus.VALID
import at.asitplus.csc.api.collection_entries.KeyParameters
import at.asitplus.csc.api.collection_entries.KeyParameters.KeyStatusOptions
import at.asitplus.csc.api.collection_entries.KeyParameters.KeyStatusOptions.ENABLED
import at.asitplus.csc.api.collection_entries.OAuthDocumentDigest
import at.asitplus.csc.datamodel.basic.SignatureQualifier
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.io.Base64UrlStrict
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.toJwsAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.wallet.lib.agent.EphemeralKeyWithSelfSignedCert
import com.benasher44.uuid.bytes
import com.benasher44.uuid.uuid4
import io.matthewnelson.encoding.core.Decoder.Companion.decodeToByteArray
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlin.random.Random


class DummyValueProvider {

    val validSignatureAlgorithms = listOf(
        RsaAlgorithm.withSHA256andPKCS1Padding,
        RsaAlgorithm.withSHA384andPKCS1Padding,
        RsaAlgorithm.withSHA512andPKCS1Padding,
        EcdsaAlgorithm.withSHA256,
        EcdsaAlgorithm.withSHA384,
        EcdsaAlgorithm.withSHA512,
    )

    suspend fun getCredentialInfo(
        certStatus: CertStatus = VALID,
        keyStatus: KeyStatusOptions = ENABLED
    ): CredentialInfo = CredentialInfo(
        credentialID = uuid4().toString(),
        signatureQualifier = SignatureQualifier.EU_EIDAS_QES,
        keyParameters = validSignatureAlgorithms.random().toCscKeyParameters(keyStatus),
        certParameters = cscCertificateParameters(certStatus),
        authParameters = AuthParameters(
            mode = AuthParameters.AuthMode.EXPLICIT,
        ),
        scal = CredentialInfo.ScalOptions.entries.random(),
        multisign = 1U,
        lang = "de"
    )

    private suspend fun cscCertificateParameters(certStatus: CertStatus) = CertificateParameters(
        status = certStatus,
        certificates = listOf(EphemeralKeyWithSelfSignedCert().getCertificate()!!),
        issuerDN = uuid4().toString(),
        serialNumber = uuid4().toString(),
        subjectDN = uuid4().toString(),
    )

    private fun X509SignatureAlgorithm.toCscKeyParameters(
        keyStatus: KeyStatusOptions,
    ): KeyParameters = KeyParameters(
        status = keyStatus,
        algo = setOf(oid),
        len = digest.outputLength.bits,
        curve = if (this is X509SignatureAlgorithm.ECDSA)
            (algorithm.toJwsAlgorithm().getOrThrow() as JwsAlgorithm.Signature.EC).ecCurve.oid
        else null
    )

    /** Deprecated [OAuthDocumentDigest], as long as [at.asitplus.wallet.lib.rqes.RqesWalletService] takes it. */
    @Suppress("DEPRECATION")
    fun buildDocumentDigests(): List<OAuthDocumentDigest> = (1..Random.nextInt(10)).map {
        OAuthDocumentDigest(
            hash = uuid4().bytes.encodeToString(Base64UrlStrict).decodeToByteArray(Base64UrlStrict),
            label = uuid4().toString(),
        )
    }
}

val SignatureAlgorithm.digest: Digest
    get() = when (this) {
        is EcdsaAlgorithm -> requireNotNull(digest) { "ECDSA without a digest: $this" }
        is RsaAlgorithm -> digest
        else -> throw IllegalArgumentException("Not an X.509 signature algorithm with a digest: $this")
    }

/** The object identifier of this signature algorithm in X.509, as in [KeyParameters.algo]. */
val SignatureAlgorithm.oid
    get() = asn1.toRepresentation().oid