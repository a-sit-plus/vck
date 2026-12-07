package at.asitplus.wallet.lib.oidvci

import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.openid.CredentialRequestProofContainer
import at.asitplus.openid.CredentialRequestProofSupported
import at.asitplus.openid.KeyAttestationRequired
import at.asitplus.openid.OpenIdConstants
import at.asitplus.openid.OpenIdConstants.ProofTypes
import at.asitplus.openid.SupportedCredentialFormat
import at.asitplus.openid.truncateToSeconds
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.JwsHeader
import at.asitplus.signum.indispensable.josef.toJwsAlgorithm
import at.asitplus.signum.indispensable.josef.typed
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.jws.JwsHeaderIdentifierFun
import at.asitplus.wallet.lib.jws.JwsHeaderModifierFun
import at.asitplus.wallet.lib.jws.JwsHeaderOpenId4VciProof
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import at.asitplus.wallet.lib.jws.JwsKeyReference
import at.asitplus.wallet.lib.jws.JwtPayloadKeyAttestation
import at.asitplus.wallet.lib.jws.JwtPayloadOpenId4VciProof
import at.asitplus.wallet.lib.jws.SignJwtExt
import at.asitplus.wallet.lib.oidvci.OpenId4VciClient.KeyAttestationInput
import kotlin.jvm.JvmOverloads
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes

/**
 * Creates the `proofs` of a credential request (OpenID4VCI 1.0, 8.2) of one proof type (Appendix F), which provide the
 * key material the issued credential will be bound to (8.1).
 *
 * [OpenId4VciClient] asks its proof creators in the order given and uses the first proof created, so list them in the
 * order of preference: the issuer accepts each of its `proof_types_supported`, and the request carries exactly one
 * (8.2). If a creator fails, the next one is asked; the credential request fails if none creates a proof although the
 * issuer lists proof types, and is sent without `proofs` only if it lists none (12.2.4).
 */
interface ProofCreator {
    /**
     * Creates the proof for a credential of [credentialFormat] to be requested from [credentialIssuer].
     *
     * @param credentialIssuer the Credential Issuer Identifier, i.e. the audience of the proof (8.2)
     * @param credentialFormat the configuration of the requested credential, whose
     * [SupportedCredentialFormat.supportedProofTypes] lists the proof types the issuer accepts for it
     * @param clientNonce the `c_nonce` from the Nonce Endpoint of the issuer (7.2), if it has one
     * @return `null` if the issuer does not accept the proof type of this creator for [credentialFormat], or a failure
     * if the proof can not be created, e.g. without a key attestation the issuer requires; either way, the next creator
     * is asked, unless the user cancelled the signature
     */
    suspend fun invoke(
        credentialIssuer: String,
        credentialFormat: SupportedCredentialFormat,
        clientNonce: String?,
    ): KmmResult<CredentialRequestProofContainer?>

    /**
     * Creates the proof like [invoke], together with the key it proves, which the issued credential has to be bound
     * to. [OpenId4VciClient] calls this one. Implement it to report the key; by default it returns the proof of
     * [invoke] with an unknown key (`null`), so a creator that only implements [invoke] keeps working with a holder of
     * one key, see [at.asitplus.wallet.lib.agent.HolderAgent.prepareCredentialStorage].
     *
     * @return the proof and its key, see [invoke]
     */
    suspend fun createProof(
        credentialIssuer: String,
        credentialFormat: SupportedCredentialFormat,
        clientNonce: String?,
    ): KmmResult<CreatedProof?> = invoke(credentialIssuer, credentialFormat, clientNonce)
        .map { proofs -> proofs?.let { CreatedProof(it, key = null) } }
}

/**
 * The [proofs] of a credential request and the [key] they prove, which the issued credential has to be bound to.
 * [key] is `null` if unknown, e.g. when the key attestation loader chooses the key, see [AttestationProofCreator].
 */
data class CreatedProof(
    val proofs: CredentialRequestProofContainer,
    val key: PublicKey?,
)

/**
 * Supplies the holder key of one credential request. Called for every request, also a retry, so no key is attested
 * twice: a key may be in only one key attestation (TS3, 2.2.2.1).
 */
fun interface ProofKeySupplier {
    /** The key to prove in a credential request described by [request]. */
    suspend fun key(request: ProofKeyRequest): KmmResult<KeyMaterial>

    companion object {
        /** Always [key], for a holder with a single key. */
        fun single(key: KeyMaterial) = ProofKeySupplier { KmmResult.success(key) }
    }
}

/**
 * What a [ProofKeySupplier] is asked a key for: a proof of [proofType] (OpenID4VCI 1.0, Appendix F), for which the
 * issuer requires a key attestation as [keyAttestationRequired] describes (12.2.4), `null` if it requires none. A
 * supplier can check the key storage requirements before creating a key (ARF WUA_05a).
 */
data class ProofKeyRequest(
    val proofType: String,
    val keyAttestationRequired: KeyAttestationRequired?,
    /**
     * The signature algorithms of the issuer's `proof_signing_alg_values_supported` for this proof type, as
     * [CredentialRequestProofSupported.supportedSigningAlgorithmsParsed] parses them: JWS `alg` names
     * (OpenID4VCI 1.0, F.1, F.3), also tolerating COSE identifiers; unknown values are left out. The key of a `jwt`
     * proof signs it, so it has to use one of them (F.1); the key of an `attestation` proof signs nothing, they
     * constrain only the `alg` of its key attestation (F.3). The proof itself is checked against the exact names.
     * A JWS name of ECDSA fixes the curve (`ES256` is P-256), a COSE identifier such as `-7` does not: use
     * [SignatureAlgorithm.equalsCryptographically] to compare by digest only.
     */
    val supportedSigningAlgorithms: Set<SignatureAlgorithm> = emptySet(),
)

/** Fail closed when proof metadata does not advertise an algorithm. */
private fun requireSupportedSigningAlgorithms(supportedAlgorithms: Collection<String>?): Collection<String> =
    supportedAlgorithms?.takeIf { it.isNotEmpty() }
        ?: throw IllegalArgumentException("Credential issuer did not advertise a proof signing algorithm")

/** Fail before signing when the selected key cannot use an algorithm advertised for this proof type. */
private fun KeyMaterial.requireSupportedSigningAlgorithm(supportedAlgorithms: Collection<String>) {
    val algorithm = signatureAlgorithm.toJwsAlgorithm().identifier
    require(algorithm in supportedAlgorithms) {
        "Proof signing algorithm $algorithm is not supported by the credential issuer"
    }
}

private fun JwsCompact<JwsHeader, *>.requireSupportedSigningAlgorithm(supportedAlgorithms: Collection<String>) {
    val algorithm = header.algorithm.identifier
    require(algorithm in supportedAlgorithms) {
        "Proof signing algorithm $algorithm is not supported by the credential issuer"
    }
}

/** Validate even custom [ProofCreator] results before [OpenId4VciClient] selects the first successful one. */
internal fun CreatedProof.requireSupportedSigningAlgorithms(credentialFormat: SupportedCredentialFormat) {
    val jwtAlgorithms = credentialFormat.supportedProofTypes?.get(ProofTypes.JWT)
        ?.supportedSigningAlgorithms?.takeIf { it.isNotEmpty() }
    proofs.jwt.orEmpty().forEach { rawProof ->
        val supportedAlgorithms = requireSupportedSigningAlgorithms(jwtAlgorithms)
        val proof = rawProof.typed<JwsHeaderOpenId4VciProof, JwtPayloadOpenId4VciProof>()
        proof.requireSupportedSigningAlgorithm(supportedAlgorithms)
        proof.header.keyAttestation?.let { rawAttestation ->
            rawAttestation.typed<JwsHeaderRfc7515, JwtPayloadKeyAttestation>()
                .requireSupportedSigningAlgorithm(supportedAlgorithms)
        }
    }
    val attestationAlgorithms = credentialFormat.supportedProofTypes?.get(ProofTypes.ATTESTATION)
        ?.supportedSigningAlgorithms?.takeIf { it.isNotEmpty() }
    proofs.attestation.orEmpty().forEach { rawAttestation ->
        rawAttestation.typed<JwsHeaderRfc7515, JwtPayloadKeyAttestation>()
            .requireSupportedSigningAlgorithm(requireSupportedSigningAlgorithms(attestationAlgorithms))
    }
}

/** Checks that [this] key attestation attests exactly [key] (TS3, 2.2.2.1); not retried with the same key. */
private fun JwsCompact<JwsHeaderRfc7515, JwtPayloadKeyAttestation>.requireAttests(key: KeyMaterial) {
    val attested = payload.attestedKeys.map { it.jwkThumbprintPlain }
    require(attested.isNotEmpty()) { "Key attestation contains no attested_keys" }
    require(attested == listOf(key.jsonWebKey.jwkThumbprintPlain)) {
        "Key attestation must attest exactly the supplied holder key"
    }
}

private val JsonWebKey.jwkThumbprintPlain: String
    get() = jwkThumbprint.substringAfterLast(':') // RFC 9278 URN to the bare thumbprint (RFC 7638)

/**
 * Creates proofs of the `jwt` proof type (OpenID4VCI 1.0, Appendix F.1): a JWT of type `openid4vci-proof+jwt`, signed
 * with the key from [keySupplier], the key the issued credential will be bound to, which the header references as
 * `jwk` or `kid`, see [selectProofJwtKeyBinding]. Its payload carries the `client_id` as `iss`, the Credential Issuer
 * Identifier as `aud`, the `c_nonce` as `nonce`, and as `iat` the time of [clock] three minutes ago, to tolerate the
 * clock skew of the issuer.
 *
 * If the issuer requires a key attestation for the `jwt` proof type (`key_attestations_required`), the proof carries
 * one in its `key_attestation` header (Appendix D), loaded with [loadKeyAttestation]. Then creating the proof fails
 * without [loadKeyAttestation], if [loadKeyAttestation] fails, or if the key attestation does not attest exactly the
 * signing key.
 *
 * Creates no proof if the issuer does not accept the `jwt` proof type for the requested credential.
 */
class JwtProofCreator(
    /** Supplies the holder key of each request, see [ProofKeySupplier]. */
    private val keySupplier: ProofKeySupplier,
    /** The client identifier to use for proof generation, which needs to align with the OAuth2 client identifier. */
    private val clientId: String,
    /** Optionally load key attestation when the issuer metadata requires it. */
    private val loadKeyAttestation: (
        suspend (KeyAttestationInput) -> KmmResult<JwsCompact<JwsHeaderRfc7515, JwtPayloadKeyAttestation>>
    )? = null,
    /**
     * Selects the key binding to embed in the [JwsHeader] of a credential request proof JWT,
     * as defined in the OpenID for Verifiable Credential Issuance specification.
     *
     * This function determines how the holder's key is referenced in the proof JWT header,
     * by selecting between two mutually exclusive binding mechanisms:
     *
     * - **`jwk`** ([JwsHeader.jsonWebKey]): embeds the [JsonWebKey] inline in the header,
     *   suitable when the holder has no associated DID.
     * - **`kid`** ([JwsHeader.keyId]): embeds a DID URL string in the header,
     *   identifying a specific key within the holder's DID Document.
     *
     * The lambda receives the current [KeyMaterial] and must return a [Pair] where:
     * - the **first** element is the [JsonWebKey] to embed as the `jwk` header parameter, or `null`,
     * - the **second** element is the DID URL string to embed as the `kid` header parameter, or `null`.
     *
     * Exactly **one** of the two values must be non-null, as `jwk` and `kid` are mutually exclusive:
     * - Returning **both non-null** will throw an [IllegalArgumentException] during proof creation.
     * - Returning **both null** will throw an [IllegalArgumentException] during proof creation.
     *
     * Defaults to selecting the [JsonWebKey] from [KeyMaterial.jsonWebKey] as the `jwk` binding,
     * which is suitable when no DID is associated with the holder.
     *
     * @see JwsHeader.jsonWebKey
     * @see JwsHeader.keyId
     */
    // Replace with a sealed interface?
    private val selectProofJwtKeyBinding: (suspend (KeyMaterial) -> Pair<JsonWebKey?, String?>) = { key ->
        Pair(key.jsonWebKey, null)
    },
    /** Clock to use for proof generation. */
    private val clock: Clock = Clock.System,
) : ProofCreator {

    /** Proves possession of [keyMaterial] in every request. */
    @JvmOverloads
    constructor(
        /** Used to prove possession of the key material for [CredentialRequestProofContainer], i.e., the holder key. */
        keyMaterial: KeyMaterial,
        /** The client identifier to use for proof generation, which needs to align with the OAuth2 client identifier. */
        clientId: String,
        /** Optionally load key attestation when the issuer metadata requires it. */
        loadKeyAttestation: (
            suspend (KeyAttestationInput) -> KmmResult<JwsCompact<JwsHeaderRfc7515, JwtPayloadKeyAttestation>>
        )? = null,
        /** See the primary constructor. */
        selectProofJwtKeyBinding: (suspend (KeyMaterial) -> Pair<JsonWebKey?, String?>) = { key ->
            Pair(key.jsonWebKey, null)
        },
        /** Clock to use for proof generation. */
        clock: Clock = Clock.System,
    ) : this(ProofKeySupplier.single(keyMaterial), clientId, loadKeyAttestation, selectProofJwtKeyBinding, clock)

    override suspend fun invoke(
        credentialIssuer: String,
        credentialFormat: SupportedCredentialFormat,
        clientNonce: String?,
    ): KmmResult<CredentialRequestProofContainer?> =
        createProof(credentialIssuer, credentialFormat, clientNonce).map { it?.proofs }

    override suspend fun createProof(
        credentialIssuer: String,
        credentialFormat: SupportedCredentialFormat,
        clientNonce: String?,
    ): KmmResult<CreatedProof?> = catching {
        credentialFormat.supportedProofTypes?.get(ProofTypes.JWT)?.let { type ->
            createCredentialRequestProofJwt(
                clientNonce = clientNonce,
                credentialIssuer = credentialIssuer,
                proofType = type,
            )
        }
    }

    internal suspend fun createCredentialRequestProofJwt(
        clientNonce: String?,
        credentialIssuer: String?,
        proofType: CredentialRequestProofSupported,
    ): CreatedProof {
        val keyAttestationRequired = proofType.keyAttestationRequired
        val advertisedAlgorithms = requireSupportedSigningAlgorithms(proofType.supportedSigningAlgorithms)
        if (keyAttestationRequired != null && loadKeyAttestation == null) {
            throw IllegalArgumentException("Key attestation required, none provided")
        }
        val key = keySupplier.key(
            ProofKeyRequest(
                ProofTypes.JWT, keyAttestationRequired, proofType.supportedSigningAlgorithmsParsed.orEmpty()
            )
        ).getOrThrow()
        key.requireSupportedSigningAlgorithm(advertisedAlgorithms)
        val keyAttestation = if (keyAttestationRequired != null) {
            loadKeyAttestation?.invoke(
                KeyAttestationInput(
                    credentialIssuer = credentialIssuer,
                    clientNonce = clientNonce,
                    supportedAlgorithms = advertisedAlgorithms,
                    requirements = keyAttestationRequired,
                    keys = listOf(key.publicKey),
                )
            )?.getOrElse { throw IllegalArgumentException("Key attestation required, none provided", it) }
        } else null
        keyAttestation?.requireSupportedSigningAlgorithm(advertisedAlgorithms)
        keyAttestation?.requireAttests(key)

        // To be refactored once signJwt is not passed in the constructor but to this function
        return CreatedProof(
            proofs = CredentialRequestProofContainer(
                jwt = setOf(
                    SignJwtExt<JwsHeaderOpenId4VciProof, JwtPayloadOpenId4VciProof>(
                        keyMaterial = key,
                        headerIdentifier = keyReference(),
                        headerFactory = JwsHeaderOpenId4VciProof,
                    ).invoke(
                        type = OpenIdConstants.PROOF_JWT_TYPE,
                        payload = JwtPayloadOpenId4VciProof(
                            issuer = clientId, // omit when token was pre-authn?
                            audience = credentialIssuer?.let { listOf(it) },
                            // Apply a bit of clock skew to avoid getting rejected by the issuer
                            issuedAt = clock.now().truncateToSeconds() - 3.minutes,
                            nonce = clientNonce,
                        ),
                        serializer = JwtPayloadOpenId4VciProof.serializer(),
                        additionalHeaderModifier = JwsHeaderModifierFun {
                            it.copy(keyAttestation = keyAttestation?.raw)
                        },
                    ).getOrThrow().raw
                )
            ),
            key = key.publicKey,
        )
    }

    /** References the key as [selectProofJwtKeyBinding] selects it. */
    private fun keyReference(): JwsHeaderIdentifierFun = JwsHeaderIdentifierFun { key ->
        val (jsonWebKey, keyId) = selectProofJwtKeyBinding.invoke(key)
        when {
            jsonWebKey != null && keyId.isNullOrEmpty() -> JwsKeyReference.Jwk(jsonWebKey)

            jsonWebKey == null && !keyId.isNullOrEmpty() -> JwsKeyReference.KeyId(keyId)

            jsonWebKey != null && !keyId.isNullOrEmpty() ->
                throw IllegalArgumentException(
                    "Key binding conflict: both 'jwk' and 'kid' are set, only one must be provided as per OID4VCI spec."
                )

            else -> // same as jsonWebKey == null && keyId.isNullOrEmpty()
                throw IllegalArgumentException(
                    "Key binding missing: neither 'jwk' nor 'kid' is set, exactly one must be provided as per OID4VCI spec."
                )
        }
    }

}

/**
 * Creates proofs of the `attestation` proof type (OpenID4VCI 1.0, Appendix F.3): exactly one key attestation in JWT
 * format (Appendix D.1), loaded with [loadKeyAttestation], without a proof of possession of the attested keys. The
 * `c_nonce` is passed to [loadKeyAttestation] as [KeyAttestationInput.clientNonce], as it has to be the `nonce` of the
 * key attestation if the issuer has a Nonce Endpoint (Appendix F.3).
 *
 * With a [keySupplier], the attestation has to attest exactly its key. Without one, [loadKeyAttestation] chooses the
 * key, and [CreatedProof.key] is `null`.
 *
 * Creating the proof fails if [loadKeyAttestation] fails. Creates no proof if the issuer does not accept the
 * `attestation` proof type for the requested credential.
 */
class AttestationProofCreator(
    /** Load the key attestation for the proof. */
    private val loadKeyAttestation: (
        suspend (KeyAttestationInput) -> KmmResult<JwsCompact<JwsHeaderRfc7515, JwtPayloadKeyAttestation>>
    ),
    /**
     * Supplies the holder key of each request to attest, see [ProofKeySupplier]; `null` lets [loadKeyAttestation]
     * choose the key. No default, so that a trailing lambda still is the [loadKeyAttestation] of the other constructor.
     */
    private val keySupplier: ProofKeySupplier?,
) : ProofCreator {

    /** [loadKeyAttestation] chooses the key to attest. */
    constructor(
        /** Load the key attestation for the proof. */
        loadKeyAttestation: (
            suspend (KeyAttestationInput) -> KmmResult<JwsCompact<JwsHeaderRfc7515, JwtPayloadKeyAttestation>>
        ),
    ) : this(loadKeyAttestation, keySupplier = null)

    override suspend fun invoke(
        credentialIssuer: String,
        credentialFormat: SupportedCredentialFormat,
        clientNonce: String?,
    ): KmmResult<CredentialRequestProofContainer?> =
        createProof(credentialIssuer, credentialFormat, clientNonce).map { it?.proofs }

    override suspend fun createProof(
        credentialIssuer: String,
        credentialFormat: SupportedCredentialFormat,
        clientNonce: String?,
    ): KmmResult<CreatedProof?> = catching {
        credentialFormat.supportedProofTypes?.get(ProofTypes.ATTESTATION)?.let { type ->
            createCredentialRequestProofAttestation(
                clientNonce = clientNonce,
                credentialIssuer = credentialIssuer,
                proofType = type,
            )
        }
    }

    internal suspend fun createCredentialRequestProofAttestation(
        clientNonce: String?,
        credentialIssuer: String?,
        proofType: CredentialRequestProofSupported,
    ): CreatedProof {
        val keyAttestationRequired = proofType.keyAttestationRequired
        val advertisedAlgorithms = requireSupportedSigningAlgorithms(proofType.supportedSigningAlgorithms)
        val key = keySupplier?.key(
            ProofKeyRequest(
                ProofTypes.ATTESTATION, keyAttestationRequired, proofType.supportedSigningAlgorithmsParsed.orEmpty()
            )
        )?.getOrThrow()
        // The attested key signs nothing here, only the key attestation has to use an advertised algorithm (F.3)
        val keyAttestation = loadKeyAttestation.invoke(
            KeyAttestationInput(
                credentialIssuer = credentialIssuer,
                clientNonce = clientNonce,
                supportedAlgorithms = advertisedAlgorithms,
                requirements = keyAttestationRequired,
                keys = listOfNotNull(key?.publicKey),
            )
        ).getOrThrow()
        keyAttestation.requireSupportedSigningAlgorithm(advertisedAlgorithms)
        key?.let { keyAttestation.requireAttests(it) }
        return CreatedProof(
            proofs = CredentialRequestProofContainer(attestation = setOf(keyAttestation.raw)),
            key = key?.publicKey,
        )
    }
}
