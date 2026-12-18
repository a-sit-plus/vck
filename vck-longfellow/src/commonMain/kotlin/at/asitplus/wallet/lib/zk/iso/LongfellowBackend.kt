package at.asitplus.wallet.lib.zk.iso

import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.iso.CoseHeaderMdoc
import at.asitplus.iso.SessionTranscript
import at.asitplus.iso.ZkDocument
import at.asitplus.iso.ZkSystemSpec
import at.asitplus.openid.truncateToSeconds
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.agent.PresentationRequestParameters
import at.asitplus.wallet.lib.agent.SubjectCredentialStore.StoreEntry
import at.asitplus.wallet.lib.cbor.CoseHeaderNone
import at.asitplus.wallet.lib.cbor.SignCoseDetached
import at.asitplus.wallet.lib.data.MdocClaimReference
import io.github.aakira.napier.Napier
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.KSerializer
import kotlinx.serialization.builtins.serializer
import org.multipaz.mdoc.zkp.ZkSystemSpec as MultipazZkSystemSpec
import org.multipaz.mdoc.zkp.longfellow.LongfellowZkSystem
import kotlin.ByteArray
import kotlin.concurrent.Volatile
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * An [IsoMdocZkBackend] implementation backed by the Longfellow-ZK zero-knowledge system
 * (via the Multipaz library).
 *
 * This class handles proof generation and verification for ISO/IEC 18013-5 mdoc credentials
 * using Longfellow-ZK circuits. It bridges internal domain models ([ZkSystemSpec], [ZkDocument],
 * [SessionTranscript]) to and from Multipaz-native data structures.
 *
 * **Lifecycle:**
 * Before invoking operations that rely on backend capabilities (e.g., [supports], [generate], [load]),
 * the backend MUST be initialized by calling [initialize].
 */
class LongfellowBackend : IsoMdocZkBackend {

    private class InitializedState(
        val backend: LongfellowZkSystem
    ) {
        val zkSystemSpecs: List<ZkSystemSpec> = backend.systemSpecs.map { it.toZkSystemSpec() }
    }

    private val initMutex = Mutex()
    @Volatile
    private var state: InitializedState? = null

    private val currentState: InitializedState
        get() = checkNotNull(state) { "LongfellowZkBackend is not initialized. Call initialize() first." }

    private fun createVerifyFn(
        zkSystemSpec: ZkSystemSpec,
        sessionTranscript: SessionTranscript,
        zkDocument: ZkDocument
    ): suspend () -> KmmResult<Unit> = {
        catching {
            currentState.backend.verifyProof(
                zkDocument = zkDocument.toMultipazZkDocument(),
                zkSystemSpec = zkSystemSpec.toMultipazZkSystemSpec(),
                sessionTranscript = sessionTranscript.toMultipazSessionTranscript(),
            )
        }
    }

    /**
     * The list of zero-knowledge system specifications available in this backend.
     *
     * @throws IllegalStateException if [initialize] has not been called.
     */
    override val zkSystemSpecs: List<ZkSystemSpec>
        get() = currentState.zkSystemSpecs

    /**
     * The identifier string of the underlying zero-knowledge engine (e.g., `"longfellow-libzk-v1"`).
     *
     * @throws IllegalStateException if [initialize] has not been called.
     */
    override val system: String
        get() = currentState.backend.name

    /**
     * Maps parameter key names to their expected kotlinx [KSerializer] instances
     * for serializing and deserializing zero-knowledge system specifications.
     */
    override val paramSerializers: Map<String, KSerializer<*>>
        get() = PARAM_SERIALIZERS

    /**
     * Determines whether the given [candidate] specification is supported by this backend.
     *
     * Support requires matching the backend [system] name and a known `circuit_hash`.
     * Candidate specs may be underspecified (omitting optional parameters) but cannot be
     * overspecified (containing extra or non-matching parameters).
     *
     * @param candidate The [ZkSystemSpec] to evaluate for support.
     * @return `true` if supported; `false` otherwise.
     * @throws IllegalStateException if [initialize] has not been called.
     */
    override fun supports(candidate: ZkSystemSpec): Boolean {
        val multipazCandidate = catching { candidate.toMultipazZkSystemSpec() }.getOrElse { return false }
        return supports(multipazCandidate)
    }

    private fun supports(candidate: MultipazZkSystemSpec): Boolean =
        currentState.backend.systemSpecs.firstOrNull { candidate.isCompatibleWith(it) } != null


    private fun chooseZkSystemSpec(
        credential: StoreEntry.Iso,
        requestedClaims: Collection<MdocClaimReference>,
        requestedZkSystemSpecs: List<ZkSystemSpec>,
    ): MultipazZkSystemSpec? {
        val multipazRequestedClaims = requestedClaims.map {
            it.toMdocRequestedClaim(credential.schemeIdentifier)
        }

        val multipazRequestedZkSystemSpecs = requestedZkSystemSpecs
            .filter { it.system == system }
            .mapNotNull { catching { it.toMultipazZkSystemSpec() }.getOrNull() }
            .filter(::supports)

        if (multipazRequestedZkSystemSpecs.isEmpty()) return null

        val backendSpec = currentState.backend.getMatchingSystemSpec(
            multipazRequestedZkSystemSpecs,
            multipazRequestedClaims
        ) ?: return null

        val selectedRequestedSpec = multipazRequestedZkSystemSpecs
            .filter { it.isCompatibleWith(backendSpec) }
            .maxByOrNull { it.params.size }
            ?: return null

        if (!selectedRequestedSpec.matchesExactly(backendSpec)) {
            Napier.w(
                "Requested ZkSystemSpec id=${selectedRequestedSpec.id} specifies only ${selectedRequestedSpec.params}, " +
                        "using the backend's parameters ${backendSpec.params}"
            )
        }

        return backendSpec.copyWithParameters(id = selectedRequestedSpec.id)
    }

    /**
     * Generates a zero-knowledge proof for a given credential and requested claim paths.
     *
     * @param request Presentation request parameters containing session context.
     * @param credential The ISO mdoc credential store entry containing attributes to disclose.
     * @param requestedClaims The requested data elements.
     * @param requestedZkSystemSpecs Acceptable ZK system specifications requested by the verifier.
     * @param keyMaterial The key material used for signing device authentication in the mDoc context.
     * @param timestamp The timestamp to use for the proof.
     * @return A [KmmResult] wrapping the generated [IsoMdocZkProof].
     * @throws IllegalStateException if [initialize] has not been called.
     */
    override suspend fun generate(
        request: PresentationRequestParameters,
        credential: StoreEntry.Iso,
        requestedClaims: Collection<MdocClaimReference>,
        requestedZkSystemSpecs: List<ZkSystemSpec>,
        keyMaterial: KeyMaterial,
        timestamp: Instant,
    ): KmmResult<IsoMdocZkProof> = catching {
        val sessionTranscript = requireNotNull(request.calcIsoSessionTranscript()) {
            "calcIsoSessionTranscript not implemented"
        }
        val selectedMultipazZkSystemSpec = requireNotNull(
            chooseZkSystemSpec(credential, requestedClaims, requestedZkSystemSpecs)
        ) { "No matching ZK system spec found" }
        val selectedZkSystemSpec = selectedMultipazZkSystemSpec.toZkSystemSpec()

        val signDeviceAuthDetached = SignCoseDetached<CoseHeaderMdoc, ByteArray>(
            keyMaterial = keyMaterial,
            headerFactory = CoseHeaderMdoc,
            protectedHeaderIdentifier = CoseHeaderNone(),
            unprotectedHeaderIdentifier = CoseHeaderNone()
        )
        val plainMultipazDocument = credential
            .discloseRequestedClaims(requestedClaims, sessionTranscript, signDeviceAuthDetached)
            .toMultipazDocument()

        val zkDocument = currentState.backend.generateProof(
            zkSystemSpec = selectedMultipazZkSystemSpec,
            document = plainMultipazDocument,
            sessionTranscript = sessionTranscript.toMultipazSessionTranscript(),
            timestamp = timestamp.truncateToSeconds(),
        ).toZkDocument()

        IsoMdocZkProof(
            zkDocument = zkDocument,
            verifyFn = createVerifyFn(selectedZkSystemSpec, sessionTranscript, zkDocument),
        )
    }

    /**
     * Constructs an [IsoMdocZkProof] handle from an existing [ZkDocument] for verification.
     *
     * @param zkDocument The received ISO mdoc ZkDocument.
     * @param sessionTranscript The ISO mdoc session transcript.
     * @param zkSystemSpec The specification matching the circuit used to generate the proof.
     * @return A [KmmResult] wrapping the executable [IsoMdocZkProof].
     * @throws IllegalArgumentException if [zkSystemSpec] is not supported by this backend.
     * @throws IllegalStateException if [initialize] has not been called.
     */
    override fun load(
        zkDocument: ZkDocument,
        sessionTranscript: SessionTranscript,
        zkSystemSpec: ZkSystemSpec
    ): KmmResult<IsoMdocZkProof> = catching {
        require(supports(zkSystemSpec)) {
            "LongfellowZkBackend cannot load this document, because it does not support spec: ${zkSystemSpec.id}"
        }
        IsoMdocZkProof(
            zkDocument = zkDocument,
            verifyFn = createVerifyFn(zkSystemSpec, sessionTranscript, zkDocument),
        )
    }

    /**
     * Initializes the Longfellow-ZK backend engine safely across coroutines.
     * Loads default circuits into memory. If already initialized, this operation is a no-op.
     *
     * @return A [KmmResult] wrapping [Unit] on success, or an exception on failure.
     */
    override suspend fun initialize(): KmmResult<Unit> = catching {
        if (state != null) return@catching

        initMutex.withLock {
            if (state == null) {
                state = InitializedState(
                    backend = LongfellowZkSystem().also { it.addDefaultCircuits() }
                )
            }
        }
    }

    companion object {

        internal const val VERSION_KEY = "version"
        internal const val CIRCUIT_HASH_KEY = "circuit_hash"
        internal const val NUM_ATTRIBUTES_KEY = "num_attributes"
        internal const val BLOCK_ENC_HASH_KEY = "block_enc_hash"
        internal const val BLOCK_ENC_SIG_KEY = "block_enc_sig"

        private val PARAM_SERIALIZERS: Map<String, KSerializer<*>> = mapOf(
            VERSION_KEY to Long.serializer(),
            CIRCUIT_HASH_KEY to String.serializer(),
            NUM_ATTRIBUTES_KEY to Long.serializer(),
            BLOCK_ENC_HASH_KEY to Long.serializer(),
            BLOCK_ENC_SIG_KEY to Long.serializer(),
        )

    }
}