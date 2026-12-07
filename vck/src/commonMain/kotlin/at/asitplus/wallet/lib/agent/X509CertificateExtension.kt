package at.asitplus.wallet.lib.agent


import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.openid.truncateToSeconds
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateExtension
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.pki.RelativeDistinguishedName
import at.asitplus.signum.indispensable.pki.TbsCertificate
import at.asitplus.signum.indispensable.pki.attributes.CommonName
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import com.ionspin.kotlin.bignum.integer.BigInteger
import io.github.aakira.napier.Napier
import kotlinx.datetime.DateTimeUnit
import kotlinx.datetime.plus
import kotlin.time.Clock

suspend fun Certificate.Companion.generateSelfSignedCertificate(
    publicKey: PublicKey,
    algorithm: SignatureAlgorithm,
    lifetimeInSeconds: Long = 30,
    extensions: List<CertificateExtension> = listOf(),
    signer: suspend (ByteArray) -> KmmResult<Signature>,
): KmmResult<Certificate> = catching {
    Napier.d { "Generating self-signed Certificate" }
    val notBeforeDate = Clock.System.now().truncateToSeconds()
    val notAfterDate = notBeforeDate.plus(lifetimeInSeconds, DateTimeUnit.SECOND)
    val name = Name(listOf(RelativeDistinguishedName(CommonName("Default"))))
    val tbsCertificate = TbsCertificate(
        serialNumber = BigInteger.ONE,
        issuerName = name,
        validFrom = notBeforeDate,
        validUntil = notAfterDate,
        signatureAlgorithm = algorithm,
        subjectName = name,
        publicKey = publicKey,
        extensions = extensions
    )

    Certificate(tbsCertificate, signer(tbsCertificate.asn1.toDer()).getOrThrow())
}
