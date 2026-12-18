package at.asitplus.wallet.lib.oidvci

import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.openid.CredentialRequestProofSupported
import at.asitplus.openid.IssuerMetadata
import at.asitplus.openid.KeyAttestationRequired
import at.asitplus.openid.OpenIdConstants
import at.asitplus.openid.OpenIdConstants.ProofTypes
import at.asitplus.openid.SupportedCredentialFormatSdJwt
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.mldsa.MlDsaJwsSignatureAlgorithms
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.es256Key
import at.asitplus.wallet.lib.jws.JwsHeaderCertOrJwk
import at.asitplus.wallet.lib.jws.JwsHeaderOpenId4VciProof
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import at.asitplus.wallet.lib.jws.JwtPayloadKeyAttestation
import at.asitplus.wallet.lib.jws.JwtPayloadOpenId4VciProof
import at.asitplus.wallet.lib.jws.SignJwt
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.collections.shouldNotContainAnyOf
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlinx.coroutines.runBlocking

/**
 * The key of a credential request comes from a key supplier for every request, so that each key is proven or attested
 * once, and the request records it as the key the credential has to be bound to.
 */
val ProofKeySupplierTest by matrixSuite {

    val issuer = "https://issuer.example.com"
    val withoutAttestation = SupportedCredentialFormatSdJwt(
        sdJwtVcType = "urn:example:credential",
        supportedProofTypes = mapOf(
            ProofTypes.JWT to CredentialRequestProofSupported(supportedSigningAlgorithms = listOf("ES256"))
        ),
    )
    val jwtWithAttestation = SupportedCredentialFormatSdJwt(
        sdJwtVcType = "urn:example:credential",
        supportedProofTypes = mapOf(
            ProofTypes.JWT to CredentialRequestProofSupported(
                supportedSigningAlgorithms = listOf("ES256"), keyAttestationRequired = KeyAttestationRequired()
            )
        ),
    )
    val attestationProof = SupportedCredentialFormatSdJwt(
        sdJwtVcType = "urn:example:credential",
        supportedProofTypes = mapOf(
            ProofTypes.ATTESTATION to CredentialRequestProofSupported(
                supportedSigningAlgorithms = listOf("ES256"), keyAttestationRequired = KeyAttestationRequired()
            )
        ),
    )

    /** Creates a new key on every call and records it, with the request it was asked for. */
    class NewKeys : ProofKeySupplier {
        val supplied = mutableListOf<KeyMaterial>()
        val requests = mutableListOf<ProofKeyRequest>()
        override suspend fun key(request: ProofKeyRequest) =
            KmmResult.success<KeyMaterial>(EphemeralKeyWithoutCert(es256Key))
            .also { supplied += it.getOrThrow(); requests += request }
    }

    /** A key attestation of [keys], in this order. */
    suspend fun keyAttestation(keys: List<KeyMaterial>) = SignJwt<JwtPayloadKeyAttestation>(
        EphemeralKeyWithoutCert(es256Key), JwsHeaderCertOrJwk()
    )(
        type = OpenIdConstants.KEY_ATTESTATION_JWT_TYPE,
        payload = JwtPayloadKeyAttestation(
            issuedAt = Clock.System.now(),
            expiration = Clock.System.now() + 1.days,
            attestedKeys = keys.mapTo(linkedSetOf()) { it.jsonWebKey },
        ),
        serializer = JwtPayloadKeyAttestation.serializer(),
    ).getOrThrow()

    test("without key attestation, a JWT proof of the supplied key") {
        val supplier = NewKeys()

        val created = JwtProofCreator(keySupplier = supplier, clientId = "client")
            .createProof(issuer, withoutAttestation, "nonce").getOrThrow().shouldNotBeNull()

        val key = supplier.supplied.single()
        created.keys shouldBe setOf(key.publicKey)
        JwsCompact<JwsHeaderOpenId4VciProof, JwtPayloadOpenId4VciProof>(
            created.proofs.jwt.shouldNotBeNull().single().toString()
        )
            .header.jsonWebKey shouldBe key.jsonWebKey
    }

    test("the key supplier receives issuer algorithms and the selected key must match one") {
        val supplier = NewKeys()
        val format = withoutAttestation.copy(supportedProofTypes = mapOf(
            ProofTypes.JWT to CredentialRequestProofSupported(supportedSigningAlgorithms = listOf("ES256"))
        ))

        JwtProofCreator(keySupplier = supplier, clientId = "client").createProof(issuer, format, "nonce")
            .getOrThrow().shouldNotBeNull()

        supplier.requests.single().supportedSigningAlgorithms shouldBe setOf(JwsAlgorithm.Signature.ES256.algorithm)

        val incompatible = format.copy(supportedProofTypes = mapOf(
            ProofTypes.JWT to CredentialRequestProofSupported(supportedSigningAlgorithms = listOf("ES384"))
        ))
        JwtProofCreator(keySupplier = NewKeys(), clientId = "client").createProof(issuer, incompatible, "nonce")
            .isFailure shouldBe true
    }

    test("the key supplier receives the issuer algorithms as supportedSigningAlgorithmsParsed parses them") {
        val supplier = NewKeys()
        val algorithms = listOf("ES256", "-35", "es512", "PS256", "unknown")
        val jwt = withoutAttestation.copy(supportedProofTypes = mapOf(
            ProofTypes.JWT to CredentialRequestProofSupported(supportedSigningAlgorithms = algorithms)
        ))
        val attestation = attestationProof.copy(supportedProofTypes = mapOf(
            ProofTypes.ATTESTATION to CredentialRequestProofSupported(
                supportedSigningAlgorithms = algorithms, keyAttestationRequired = KeyAttestationRequired()
            )
        ))

        JwtProofCreator(keySupplier = supplier, clientId = "client").createProof(issuer, jwt, "nonce")
            .getOrThrow().shouldNotBeNull()
        AttestationProofCreator(
            loadKeyAttestation = { catching { keyAttestation(supplier.supplied.takeLast(1)) } },
            keySupplier = supplier,
        ).createProof(issuer, attestation, "nonce").getOrThrow().shouldNotBeNull()

        // "-35" is the COSE identifier of ES384, tolerated; "es512" is no JWS name, as they are case-sensitive
        supplier.requests.map { it.supportedSigningAlgorithms } shouldBe List(2) {
            setOf(
                JwsAlgorithm.Signature.ES256.algorithm, // the JWS name fixes the curve, the COSE identifier -35 does not
                EcdsaAlgorithm.withSHA384,
                SignatureAlgorithm.RSAwithSHA256andPSSPadding,
            )
        }
    }

    test("a JWT proof of an ML-DSA-65 key if the issuer advertises ML-DSA-65, and none otherwise") {
        val mlDsaKey = EphemeralKeyWithoutCert(configure = { mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_65 } })
        val creator = JwtProofCreator(keySupplier = { KmmResult.success(mlDsaKey) }, clientId = "client")
        val advertised = withoutAttestation.copy(supportedProofTypes = mapOf(
            ProofTypes.JWT to CredentialRequestProofSupported(
                supportedSigningAlgorithms = listOf("ES256", "ML-DSA-65")
            )
        ))

        val created = creator.createProof(issuer, advertised, "nonce")
        val notAdvertised = creator.createProof(issuer, withoutAttestation, "nonce")

        created.getOrThrow().shouldNotBeNull().apply {
            keys shouldBe setOf(mlDsaKey.publicKey)
            val proof = proofs.jwt.shouldNotBeNull().single().toString()
            JwsCompact<JwsHeaderOpenId4VciProof, JwtPayloadOpenId4VciProof>(proof)
                .header.algorithm shouldBe MlDsaJwsSignatureAlgorithms.ML_DSA_65
        }
        notAdvertised.isFailure shouldBe true
    }

    test("JWT proof creation fails when issuer algorithms are absent or empty") {
        val supplier = NewKeys()
        val creator = JwtProofCreator(keySupplier = supplier, clientId = "client")

        creator.createProof(
            issuer,
            withoutAttestation.copy(supportedProofTypes = mapOf(
                ProofTypes.JWT to CredentialRequestProofSupported(supportedSigningAlgorithms = null)
            )),
            "nonce",
        ).isFailure shouldBe true

        supplier.requests.shouldBeEmpty()

        creator.createProof(
            issuer,
            withoutAttestation.copy(supportedProofTypes = mapOf(
                ProofTypes.JWT to CredentialRequestProofSupported(supportedSigningAlgorithms = emptyList())
            )),
            "nonce",
        ).isFailure shouldBe true
    }

    test("attestation proof creation fails when issuer algorithms are absent or empty") {
        val creator = AttestationProofCreator(
            loadKeyAttestation = { catching { keyAttestation(listOf(EphemeralKeyWithoutCert(es256Key))) } },
        )

        listOf<Collection<String>?>(null, emptyList()).forEach { algorithms ->
            val format = attestationProof.copy(supportedProofTypes = mapOf(
                ProofTypes.ATTESTATION to CredentialRequestProofSupported(supportedSigningAlgorithms = algorithms)
            ))
            creator.createProof(issuer, format, "nonce").isFailure shouldBe true
        }
    }

    test("an attestation proof must use an issuer-supported attestation algorithm") {
        val format = attestationProof.copy(supportedProofTypes = mapOf(
            ProofTypes.ATTESTATION to CredentialRequestProofSupported(supportedSigningAlgorithms = listOf("ES384"))
        ))

        AttestationProofCreator(
            loadKeyAttestation = { catching { keyAttestation(listOf(EphemeralKeyWithoutCert(es256Key))) } },
        ).createProof(issuer, format, "nonce").isFailure shouldBe true
    }

    test("an attestation proof of a key of an algorithm the issuer does not list for signing is created") {
        // The issuer allows ES256 only, which constrains the key attestation, but not the attested key (F.3)
        val es384Key = EphemeralKeyWithoutCert(configure = {
            ec {
                curve = ECCurve.SECP_384_R_1
                digest = Digest.SHA384
            }
        })
        val supplier = ProofKeySupplier { KmmResult.success(es384Key) }

        val created = AttestationProofCreator(
            loadKeyAttestation = { catching { keyAttestation(listOf(es384Key)) } },
            keySupplier = supplier,
        ).createProof(issuer, attestationProof, "nonce").getOrThrow().shouldNotBeNull()

        created.keys shouldBe setOf(es384Key.publicKey)
        JwsCompact<JwsHeaderRfc7515, JwtPayloadKeyAttestation>(
            created.proofs.attestation.shouldNotBeNull().single().toString()
        )
            .header.algorithm.identifier shouldBe "ES256"
    }

    test("with key attestation, a JWT proof signed with the supplied key, attesting it") {
        val supplier = NewKeys()
        var input: OpenId4VciClient.KeyAttestationInput? = null

        val created = JwtProofCreator(
            keySupplier = supplier,
            clientId = "client",
            loadKeyAttestation = { input = it; catching { keyAttestation(supplier.supplied) } },
        ).createProof(issuer, jwtWithAttestation, "nonce").getOrThrow().shouldNotBeNull()

        val key = supplier.supplied.single()
        input.shouldNotBeNull().keys shouldContainExactly listOf(key.publicKey)
        created.keys shouldBe setOf(key.publicKey)
        JwsCompact<JwsHeaderOpenId4VciProof, JwtPayloadOpenId4VciProof>(
            created.proofs.jwt.shouldNotBeNull().single().toString()
        )
            .header.jsonWebKey shouldBe key.jsonWebKey
    }

    test("a key attestation of another key, or of more keys, fails") {
        val supplier = NewKeys()

        JwtProofCreator(
            keySupplier = supplier,
            clientId = "client",
            loadKeyAttestation = { catching { keyAttestation(listOf(EphemeralKeyWithoutCert(es256Key))) } },
        ).createProof(issuer, jwtWithAttestation, "nonce").isFailure shouldBe true

        JwtProofCreator(
            keySupplier = supplier,
            clientId = "client",
            loadKeyAttestation = {
                catching { keyAttestation(listOf(supplier.supplied.last(), EphemeralKeyWithoutCert(es256Key))) }
            },
        ).createProof(issuer, jwtWithAttestation, "nonce").isFailure shouldBe true

        JwtProofCreator(
            keySupplier = supplier,
            clientId = "client",
            loadKeyAttestation = {
                catching { keyAttestation(listOf(EphemeralKeyWithoutCert(es256Key), supplier.supplied.last())) }
            },
        ).createProof(issuer, jwtWithAttestation, "nonce").isFailure shouldBe true
    }

    test("an attestation proof attests the supplied key") {
        val supplier = NewKeys()
        var input: OpenId4VciClient.KeyAttestationInput? = null

        val created = AttestationProofCreator(
            loadKeyAttestation = { input = it; catching { keyAttestation(supplier.supplied) } },
            keySupplier = supplier,
        ).createProof(issuer, attestationProof, "nonce").getOrThrow().shouldNotBeNull()

        val key = supplier.supplied.single().publicKey
        input.shouldNotBeNull().keys shouldContainExactly listOf(key)
        created.keys shouldBe setOf(key)
        created.proofs.attestation.shouldNotBeNull().shouldHaveSize(1)
    }

    test("the key supplier gets the proof type and the key attestation requirements of the request") {
        val required = KeyAttestationRequired(keyStorage = listOf("iso_18045_high"))
        val es256 = setOf(JwsAlgorithm.Signature.ES256.algorithm)
        val jwtRequiring = SupportedCredentialFormatSdJwt(
            sdJwtVcType = "urn:example:credential",
            supportedProofTypes = mapOf(
                ProofTypes.JWT to CredentialRequestProofSupported(
                    supportedSigningAlgorithms = listOf("ES256"), keyAttestationRequired = required
                )
            ),
        )
        val attestationRequiring = SupportedCredentialFormatSdJwt(
            sdJwtVcType = "urn:example:credential",
            supportedProofTypes = mapOf(
                ProofTypes.ATTESTATION to CredentialRequestProofSupported(
                    supportedSigningAlgorithms = listOf("ES256"), keyAttestationRequired = required
                )
            ),
        )
        val supplier = NewKeys()

        JwtProofCreator(keySupplier = supplier, clientId = "client")
            .createProof(issuer, withoutAttestation, "nonce").getOrThrow().shouldNotBeNull()
        JwtProofCreator(
            keySupplier = supplier,
            clientId = "client",
            loadKeyAttestation = { catching { keyAttestation(supplier.supplied.takeLast(1)) } },
        ).createProof(issuer, jwtRequiring, "nonce").getOrThrow().shouldNotBeNull()
        AttestationProofCreator(
            loadKeyAttestation = { catching { keyAttestation(supplier.supplied.takeLast(1)) } },
            keySupplier = supplier,
        ).createProof(issuer, attestationRequiring, "nonce").getOrThrow().shouldNotBeNull()

        supplier.requests shouldContainExactly listOf(
            ProofKeyRequest(ProofTypes.JWT, keyAttestationRequired = null, supportedSigningAlgorithms = es256),
            ProofKeyRequest(ProofTypes.JWT, required, supportedSigningAlgorithms = es256),
            ProofKeyRequest(ProofTypes.ATTESTATION, required, supportedSigningAlgorithms = es256),
        )
    }

    test("an attestation proof of another key than the supplied one fails") {
        val supplier = NewKeys()

        AttestationProofCreator(
            loadKeyAttestation = { catching { keyAttestation(listOf(EphemeralKeyWithoutCert(es256Key))) } },
            keySupplier = supplier,
        ).createProof(issuer, attestationProof, "nonce").isFailure shouldBe true
    }

    test("an attestation proof without key supplier reports no key, as before") {
        AttestationProofCreator { catching { keyAttestation(listOf(EphemeralKeyWithoutCert(es256Key))) } }
            .createProof(issuer, attestationProof, "nonce").getOrThrow().shouldNotBeNull()
            .keys shouldBe emptySet()
    }

    test("a single key is proven in every request") {
        val key = EphemeralKeyWithoutCert(es256Key)
        val creator = JwtProofCreator(key, "client")

        creator.createProof(issuer, withoutAttestation, "nonce").getOrThrow().shouldNotBeNull()
            .keys shouldBe setOf(key.publicKey)
        creator.createProof(issuer, withoutAttestation, "new nonce").getOrThrow().shouldNotBeNull()
            .keys shouldBe setOf(key.publicKey)
    }

    test("a JWT proof creator reports exactly the key it proves") {
        val key = EphemeralKeyWithoutCert()

        val created = JwtProofCreator(key, "client")
            .createProof(issuer, withoutAttestation, "nonce").getOrThrow().shouldNotBeNull()

        created.keys shouldBe setOf(key.publicKey)
        JwsCompact<JwsHeaderOpenId4VciProof, JwtPayloadOpenId4VciProof>(
            created.proofs.jwt.shouldNotBeNull().single().toString()
        )
            .header.jsonWebKey shouldBe key.jsonWebKey
    }

    test("every credential request gets a fresh key, and records it") {
        val supplier = NewKeys()
        val client = OpenId4VciClient(proofCreators = listOf(JwtProofCreator(keySupplier = supplier, clientId = "client")))
        val metadata = IssuerMetadata(
            credentialIssuer = issuer,
            credentialEndpointUrl = "$issuer/credential",
            supportedCredentialConfigurations = mapOf("configuration" to withoutAttestation),
        )

        val first = client.createCredential(metadata, "configuration", "nonce").getOrThrow()
        val retry = client.createCredential(metadata, "configuration", "new nonce").getOrThrow()

        first.shouldBeInstanceOf<OpenId4VciClient.CredentialRequest.Plain>()
        first.proofKeys shouldContainExactly setOf(supplier.supplied[0].publicKey)
        retry.proofKeys shouldContainExactly setOf(supplier.supplied[1].publicKey)
        retry.proofKeys shouldNotContainAnyOf first.proofKeys
    }
}

/** Whether a credential configuration requires holder binding is recorded with the request and its credentials. */
val HolderBindingRequiredTest by matrixSuite {

    fun metadata(format: SupportedCredentialFormatSdJwt) = IssuerMetadata(
        credentialIssuer = "https://issuer.example.com",
        credentialEndpointUrl = "https://issuer.example.com/credential",
        supportedCredentialConfigurations = mapOf("configuration" to format),
    )
    val client = OpenId4VciClient(
        proofCreators = listOf(JwtProofCreator(runBlocking { EphemeralKeyWithoutCert(es256Key) }, "client"))
    )

    test("a configuration with cryptographic_binding_methods_supported requires holder binding") {
        val format = SupportedCredentialFormatSdJwt(
            sdJwtVcType = "urn:example:credential",
            supportedBindingMethods = setOf("jwk"),
            supportedProofTypes = mapOf(ProofTypes.JWT to CredentialRequestProofSupported(supportedSigningAlgorithms = listOf("ES256"))),
        )

        client.createCredential(metadata(format), "configuration", "nonce").getOrThrow()
            .holderBindingRequired shouldBe true
    }

    test("a configuration without cryptographic_binding_methods_supported requires none, and gets no proof") {
        val format = SupportedCredentialFormatSdJwt(sdJwtVcType = "urn:example:credential")

        val request = client.createCredential(metadata(format), "configuration", "nonce").getOrThrow()
            .shouldBeInstanceOf<OpenId4VciClient.CredentialRequest.Plain>()

        request.holderBindingRequired shouldBe false
        request.request.proofs shouldBe null
        request.proofKeys.shouldBeEmpty()
    }

    test("a configuration with proof types but without binding methods gets a proof and requires its key") {
        val format = SupportedCredentialFormatSdJwt(
            sdJwtVcType = "urn:example:credential",
            supportedProofTypes = mapOf(ProofTypes.JWT to CredentialRequestProofSupported(supportedSigningAlgorithms = listOf("ES256"))),
        )

        val request = client.createCredential(metadata(format), "configuration", "nonce").getOrThrow()
            .shouldBeInstanceOf<OpenId4VciClient.CredentialRequest.Plain>()

        request.request.proofs.shouldNotBeNull()
        request.holderBindingRequired shouldBe true
        request.proofKeys.shouldHaveSize(1)
    }
}
