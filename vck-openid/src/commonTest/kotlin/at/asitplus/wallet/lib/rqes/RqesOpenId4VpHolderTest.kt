package at.asitplus.wallet.lib.rqes

import at.asitplus.catchingUnwrapped
import at.asitplus.csc.api.QtspSignatureRequest
import at.asitplus.csc.api.SignHashRequestParameters
import at.asitplus.csc.api.collection_entries.CertificateParameters
import at.asitplus.csc.api.collection_entries.DocumentDigest
import at.asitplus.csc.api.collection_entries.KeyParameters
import at.asitplus.csc.datamodel.basic.ConformanceLevel
import at.asitplus.csc.datamodel.basic.SignatureFormat
import at.asitplus.csc.datamodel.basic.SignatureQualifier
import at.asitplus.openid.AuthenticationRequestParameters
import at.asitplus.openid.CscAuthorizationDetails
import at.asitplus.openid.TokenRequestParameters
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.WellKnownDigest
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.EphemeralKeyWithSelfSignedCert
import at.asitplus.wallet.lib.oauth2.OAuth2Client
import at.asitplus.wallet.lib.rqes.helper.DummyValueProvider
import at.asitplus.wallet.lib.rqes.helper.oid
import com.benasher44.uuid.bytes
import com.benasher44.uuid.uuid4
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf

val RqesOpenId4VpHolderTest by matrixSuite {

    fixture {
        object {
            val dummyValueProvider = DummyValueProvider()
            val rqesWalletService = RqesWalletService(
                oauth2Client = OAuth2Client(signPushedAuthorizationRequest = null)
            )
            val baseSignatureProperties = RqesWalletService.SignatureProperties()
        }
    } - {

        test("Invalid signing certificate throws") {
            it.dummyValueProvider.getCredentialInfo(
                CertificateParameters.CertStatus.VALID,
                KeyParameters.KeyStatusOptions.DISABLED
            ).let {
                shouldThrow<IllegalArgumentException> { it.toSigningCredential() }
            }

            it.dummyValueProvider.getCredentialInfo(
                CertificateParameters.CertStatus.EXPIRED,
                KeyParameters.KeyStatusOptions.ENABLED
            ).let {
                shouldThrow<IllegalArgumentException> { it.toSigningCredential() }
            }

            it.dummyValueProvider.getCredentialInfo(
                CertificateParameters.CertStatus.REVOKED,
                KeyParameters.KeyStatusOptions.ENABLED
            ).let {
                shouldThrow<IllegalArgumentException> { it.toSigningCredential() }
            }

            it.dummyValueProvider.getCredentialInfo(
                CertificateParameters.CertStatus.SUSPENDED,
                KeyParameters.KeyStatusOptions.ENABLED
            ).let {
                shouldThrow<IllegalArgumentException> { it.toSigningCredential() }
            }
        }

        test("certificate without certParameters is invalid") {
            val validCert = it.dummyValueProvider.getCredentialInfo()
            validCert.copy(
                certParameters = null
            ).apply {
                shouldThrow<IllegalArgumentException> { this.toSigningCredential() }
            }
        }

        test("certificate without status is valid") {
            val validCert = it.dummyValueProvider.getCredentialInfo()
            validCert.copy(
                certParameters = CertificateParameters(
                    status = null,
                    certificates = listOf(EphemeralKeyWithSelfSignedCert().getCertificate()!!),
                    issuerDN = uuid4().toString(),
                    serialNumber = uuid4().toString(),
                    subjectDN = uuid4().toString(),
                ),
            ).apply {
                this.toSigningCredential()
            }
        }

        test("certificate without certparameters is invalid") {
            val validCert = it.dummyValueProvider.getCredentialInfo()
            validCert.copy(
                certParameters = it.dummyValueProvider.getCredentialInfo().certParameters!!.copy(certificates = null)
            ).apply {
                shouldThrow<IllegalArgumentException> { this.toSigningCredential() }
            }
        }

        test("CscAuthDetails respects SigningCredential") {
            val digests = it.dummyValueProvider.buildDocumentDigests()
            val validCert = it.dummyValueProvider.getCredentialInfo()
            val validSigningAlgo = validCert.keyParameters.algo.shuffled().firstNotNullOf { oid ->
                catchingUnwrapped { SignatureAlgorithm.entries.first { it.oid == oid } }.getOrNull()
            }
            val signatureProperties = it.baseSignatureProperties.copy(
                signatureFormat = SignatureFormat.entries.random(),
                conformanceLevel = ConformanceLevel.entries.random(),
            )
            val authDetails = it.rqesWalletService.getCscAuthenticationDetails(
                signingCredential = validCert.toSigningCredential(), digests,
                validSigningAlgo.digest,
                signatureProperties = signatureProperties,
            )
            authDetails.shouldBeInstanceOf<CscAuthorizationDetails>().apply {
                this.credentialID shouldBe validCert.credentialID
                this.signatureQualifier shouldBe SignatureQualifier.EU_EIDAS_QES
                this.documentDigests.size shouldBe digests.size
                this.hashAlgorithmOid shouldBe validSigningAlgo.digest.asn1.toRepresentation().oid
            }
            val serialized = joseCompliantSerializer.encodeToString(authDetails)
            joseCompliantSerializer.decodeFromString<CscAuthorizationDetails>(serialized)
                .shouldBe(authDetails)
        }

        test("CscDocumentDigest respects SigningCredential") {
            val digests = it.dummyValueProvider.buildDocumentDigests()
            val signatureProperties = it.baseSignatureProperties.copy(
                signatureFormat = SignatureFormat.entries.random(),
                conformanceLevel = ConformanceLevel.entries.random(),
            )
            val validCert = it.dummyValueProvider.getCredentialInfo()
            val testDocumentDigests = it.rqesWalletService.getCscDocumentDigests(
                digests,
                validCert.toSigningCredential().supportedSigningAlgorithms.first(),
                signatureProperties = signatureProperties,
            )
            with(testDocumentDigests) {
                this shouldNotBe null
                this.signAlgoOid shouldBe validCert.toSigningCredential().supportedSigningAlgorithms.first().oid
                // These change before each test
                this.signatureFormat shouldBe signatureProperties.signatureFormat
                this.conformanceLevel shouldBe signatureProperties.conformanceLevel
                this.signedEnvelopeProperty shouldBe signatureProperties.signedEnvelopeProperty
            }
            val serialized = joseCompliantSerializer.encodeToString(DocumentDigest.serializer(), testDocumentDigests)
            val deserialized = joseCompliantSerializer.decodeFromString(DocumentDigest.serializer(), serialized)
            deserialized shouldNotBe null
            deserialized shouldBe testDocumentDigests
        }

        test("AuthenticationRequest SERVICE") {
            val request = it.rqesWalletService.createServiceAuthenticationRequest()
            request.credentialID shouldBe null
            request.signatureQualifier shouldBe null
            request.numSignatures shouldBe null

            val serialized = joseCompliantSerializer.encodeToString(request)
            joseCompliantSerializer.decodeFromString<AuthenticationRequestParameters>(serialized)
                .shouldBe(request)
        }

        test("AuthenticationRequest CREDENTIAL") {
            val documentDigests = it.dummyValueProvider.buildDocumentDigests()
            val validCert = it.dummyValueProvider.getCredentialInfo()
            val signatureProperties = it.baseSignatureProperties.copy(
                signatureFormat = SignatureFormat.entries.random(),
                conformanceLevel = ConformanceLevel.entries.random(),
            )
            val request = it.rqesWalletService.createCredentialAuthenticationRequest(
                signingCredential = validCert.toSigningCredential(),
                documentDigests = documentDigests,
                redirectUrl = "someOtherURL",
                hashAlgorithm = WellKnownDigest.entries.random(),
                signatureProperties = signatureProperties,
            )

            request.redirectUrl shouldBe "someOtherURL"
            request.authorizationDetails.shouldNotBeNull().forEach {
                it.shouldBeInstanceOf<CscAuthorizationDetails>()
                it.documentDigests shouldBe documentDigests
            }

            val serialized = joseCompliantSerializer.encodeToString(request)
            joseCompliantSerializer.decodeFromString<AuthenticationRequestParameters>(serialized)
                .shouldBe(request)
        }

        test("TokenRequest") {
            val validCert = it.dummyValueProvider.getCredentialInfo()
            val signatureProperties = it.baseSignatureProperties.copy(
                signatureFormat = SignatureFormat.entries.random(),
                conformanceLevel = ConformanceLevel.entries.random(),
            )
            val request = it.rqesWalletService.createOAuth2TokenRequest(
                state = uuid4().toString(),
                authorization = OAuth2Client.AuthorizationForToken.Code(uuid4().toString()),
                authorizationDetails = setOf(
                    it.rqesWalletService.getCscAuthenticationDetails(
                        signingCredential = validCert.toSigningCredential(),
                        it.dummyValueProvider.buildDocumentDigests(),
                        WellKnownDigest.entries.random(),
                        signatureProperties = signatureProperties,
                    )
                )
            )
            request.authorizationDetails shouldNotBe null

            val serialized = joseCompliantSerializer.encodeToString(request)
            joseCompliantSerializer.decodeFromString<TokenRequestParameters>(serialized)
                .shouldBe(request)
        }

        test("SignHash") {
            val validCert = it.dummyValueProvider.getCredentialInfo()
            val validSigningAlgo = validCert.keyParameters.algo.shuffled().firstNotNullOf { oid ->
                catchingUnwrapped { SignatureAlgorithm.entries.first { it.oid == oid } }.getOrNull()
            }

            val request = it.rqesWalletService.createSignHashRequestParameters(
                signingCredential = validCert.toSigningCredential(),
                dtbsr = listOf(uuid4().bytes),
                sad = uuid4().toString(),
                signatureAlgorithm = validSigningAlgo,
            ).shouldBeInstanceOf<SignHashRequestParameters>()

            request.credentialId shouldBe validCert.credentialID
            request.signAlgoOid shouldBe validSigningAlgo.oid

            val serialized = joseCompliantSerializer.encodeToString(request)
            joseCompliantSerializer.decodeFromString<QtspSignatureRequest>(serialized)
                .shouldBe(request)
        }
    }
}

val SignatureAlgorithm.digest: Digest
    get() = when (this) {
        is EcdsaAlgorithm -> requireNotNull(digest) { "ECDSA without a digest: $this" }
        is RsaAlgorithm -> digest
        else -> throw IllegalArgumentException("Not an X.509 signature algorithm with a digest: $this")
    }