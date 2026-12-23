package at.asitplus.wallet.lib.agent

/*
 * Software Name : VC-K
 * SPDX-FileCopyrightText: Copyright (c) A-SIT Plus GmbH
 * SPDX-License-Identifier: Apache-2.0
 *
 * Modifications: According to the W3C Verifiable Credential Data Model 1.1 https://www.w3.org/TR/vc-data-model-1.1/#jwt-encoding,
 * "iss MUST represent the issuer property of a verifiable credential or the holder property of a verifiable presentation."
 * So in this case the issuer is the wallet holder, represented by it's DID.
 * SPDX-FileCopyrightText: Copyright (c) Orange Business
 *
 * This software is distributed under the Apache License 2.0,
 * see the "LICENSE" file for more details
 */

import at.asitplus.KmmResult
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.catching
import at.asitplus.catchingUnwrapped
import at.asitplus.iso.CoseHeaderMdoc
import at.asitplus.iso.DeviceAuth
import at.asitplus.iso.DeviceNameSpaces
import at.asitplus.iso.DeviceResponse
import at.asitplus.iso.DeviceSigned
import at.asitplus.iso.DeviceSignedItem
import at.asitplus.iso.DeviceSignedItemList
import at.asitplus.iso.Document
import at.asitplus.iso.IsoConstants
import at.asitplus.iso.IssuerSigned
import at.asitplus.iso.IssuerSignedList
import at.asitplus.iso.ZkDocument
import at.asitplus.openid.QesApprovalRequest
import at.asitplus.openid.dcql.DCQLClaimsQueryResult
import at.asitplus.openid.dcql.DCQLCredentialQueryMatchingResult
import at.asitplus.openid.dcql.DCQLCredentialQueryMatchingResult.*
import at.asitplus.openid.truncateToSeconds
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.equalsCryptographically
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.io.Base64UrlStrict
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.wallet.lib.agent.SubjectCredentialStore.StoreEntry
import at.asitplus.wallet.lib.cbor.CoseHeaderNone
import at.asitplus.wallet.lib.cbor.SignCoseDetached
import at.asitplus.wallet.lib.cbor.SignCoseDetachedFun
import at.asitplus.wallet.lib.data.KeyBindingJws
import at.asitplus.wallet.lib.data.MdocClaimReference
import at.asitplus.wallet.lib.data.VerifiablePresentation
import at.asitplus.wallet.lib.data.VerifiablePresentationJws
import at.asitplus.wallet.lib.extensions.sdHashInput
import at.asitplus.wallet.lib.jws.JwsContentTypeConstants
import at.asitplus.wallet.lib.jws.JwsHeaderCertOrJwk
import at.asitplus.wallet.lib.jws.JwsHeaderNone
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import at.asitplus.wallet.lib.jws.SdJwtSigned
import at.asitplus.wallet.lib.jws.SignJwt
import at.asitplus.wallet.lib.jws.SignJwtFun
import at.asitplus.wallet.lib.zk.iso.IsoMdocZkEngine
import io.matthewnelson.encoding.core.Decoder.Companion.decodeToByteArray
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.jvm.JvmOverloads
import kotlin.time.Clock

/**
 * Creates presentations of stored credentials, each signed with the key its credential is bound to (see
 * [StoreEntry.holderKey]), as [holderKeyResolver] finds it. Signs one presentation after the other.
 */
class VerifiablePresentationFactory private constructor(
    private val holderKeyResolver: HolderKeyResolver,
    private val signers: Signers,
    private val mdocZkEngine: IsoMdocZkEngine,
    /** Clock to use for timestamps in the presentations generated. */
    private val clock: Clock,
) {
    /** The signers to use with a resolved holder key. */
    private class Signers(
        val verifiablePresentation: (KeyMaterial) -> SignJwtFun<JwsHeaderRfc7515, VerifiablePresentationJws>,
        val keyBinding: (KeyMaterial) -> SignJwtFun<JwsHeaderRfc7515, KeyBindingJws>,
        val deviceAuthDetached: (KeyMaterial) -> SignCoseDetachedFun<CoseHeaderMdoc, ByteArray>,
    )

    /** Signs each credential with its key from [holderKeyResolver], using signers built by the given factories. */
    @JvmOverloads
    constructor(
        holderKeyResolver: HolderKeyResolver,
        signVerifiablePresentation: (KeyMaterial) -> SignJwtFun<JwsHeaderRfc7515, VerifiablePresentationJws> =
            { SignJwt(it, JwsHeaderCertOrJwk()) },
        signKeyBinding: (KeyMaterial) -> SignJwtFun<JwsHeaderRfc7515, KeyBindingJws> =
            { SignJwt(it, JwsHeaderNone()) },
        mdocZkEngine: IsoMdocZkEngine = IsoMdocZkEngine(),
        signDeviceAuthDetached: (KeyMaterial) -> SignCoseDetachedFun<CoseHeaderMdoc, ByteArray> = {
            SignCoseDetached(
                keyMaterial = it,
                headerFactory = CoseHeaderMdoc,
                protectedHeaderIdentifier = CoseHeaderNone(),
                unprotectedHeaderIdentifier = CoseHeaderNone()
            )
        },
        clock: Clock = Clock.System,
    ) : this(
        holderKeyResolver = holderKeyResolver,
        signers = Signers(signVerifiablePresentation, signKeyBinding, signDeviceAuthDetached),
        mdocZkEngine = mdocZkEngine,
        clock = clock,
    )

    /** Signs with [keyMaterial] and the given signers, for credentials bound to [keyMaterial] only. */
    @Deprecated(
        "Use the constructor taking a holderKeyResolver, which signs each credential with the key it is bound to",
        ReplaceWith(
            "VerifiablePresentationFactory(holderKeyResolver = HolderKeyResolver.single(keyMaterial), " +
                    "signVerifiablePresentation = { signVerifiablePresentation }, signKeyBinding = { signKeyBinding }, " +
                    "mdocZkEngine = mdocZkEngine, signDeviceAuthDetached = { signDeviceAuthDetached }, clock = clock)",
            "at.asitplus.wallet.lib.agent.HolderKeyResolver",
        )
    )
    @JvmOverloads
    constructor(
        keyMaterial: KeyMaterial,
        signVerifiablePresentation: SignJwtFun<JwsHeaderRfc7515, VerifiablePresentationJws> =
            SignJwt(keyMaterial, JwsHeaderCertOrJwk()),
        signKeyBinding: SignJwtFun<JwsHeaderRfc7515, KeyBindingJws> =
            SignJwt(keyMaterial, JwsHeaderNone()),
        mdocZkEngine: IsoMdocZkEngine = IsoMdocZkEngine(),
        signDeviceAuthDetached: SignCoseDetachedFun<CoseHeaderMdoc, ByteArray> = SignCoseDetached(
            keyMaterial = keyMaterial,
            headerFactory = CoseHeaderMdoc,
            protectedHeaderIdentifier = CoseHeaderNone(),
            unprotectedHeaderIdentifier = CoseHeaderNone()
        ),
        clock: Clock = Clock.System,
    ) : this(
        holderKeyResolver = HolderKeyResolver.single(keyMaterial),
        signers = Signers({ signVerifiablePresentation }, { signKeyBinding }, { signDeviceAuthDetached }),
        mdocZkEngine = mdocZkEngine,
        clock = clock,
    )

    /**
     * The key [credential] is bound to, failing if it is not holder-bound, if its key can't be read, e.g. a `cnf` with a
     * `kid`, or if the key can't be resolved.
     */
    private suspend fun holderKeyOf(credential: StoreEntry): KeyMaterial {
        val boundKey = credential.holderKey()
            ?: throw PresentationException(
                if (credential.isHolderBound()) "The credential is bound to a holder key that can't be read"
                else "The credential is not bound to a holder key"
            )
        return holderKeyResolver.resolve(boundKey).getOrElse {
            throw PresentationException("The holder key of the credential can not be used", it)
        }
    }

    /**
     * Creates one Device Response while preserving every selected document and its order. A collection is used rather
     * than a map because one credential may satisfy more than one `DocRequest`.
     *
     * The response has version 1.1 if every document names its [IsoPresentationParameters.docRequestId], i.e. "when the
     * mdoc applies the extended request processing logic" of a request with use cases, and 1.0 otherwise
     * (ISO/IEC FDIS 18013-5:2026, 9.3.2, 9.3.3).
     */
    suspend fun createVerifiablePresentation(
        request: PresentationRequestParameters,
        isoPresentationParameters: Collection<IsoPresentationParameters>,
    ): KmmResult<CreatePresentationResult.DeviceResponse> = catching {
        createIsoPresentation(
            request = request,
            isoPresentationParameters = isoPresentationParameters,
        )
    }

    suspend fun createVerifiablePresentation(
        request: PresentationRequestParameters,
        credential: StoreEntry,
        disclosedAttributes: DCQLCredentialQueryMatchingResult,
        zkMetadata: ZkMetadata? = null
    ): KmmResult<CreatePresentationResult> = catching {
        when (credential) {
            // A VC is presented as a whole, also if claims are requested: a presentation may contain claims that
            // are not selectively disclosable in addition to the requested ones (OpenID4VP 1.0, 6.4.1)
            is StoreEntry.Vc -> createVcPresentation(
                request = request,
                validCredentials = listOf(credential),
            )

            is StoreEntry.SdJwt -> createSdJwtPresentation(
                request = request,
                validSdJwtCredential = credential,
                disclosures = credential.loadDisclosures(disclosedAttributes),
            )

            is StoreEntry.Iso -> createIsoPresentation(
                request = request,
                isoPresentationParameters = listOf(
                    IsoPresentationParameters.create(
                        credential = credential,
                        claims = disclosedAttributes.toRequestedIsoClaims(credential),
                        zkMetadata = zkMetadata
                    ).getOrThrow()
                ),
            )
        }
    }

    private fun DCQLCredentialQueryMatchingResult.toRequestedIsoClaims(
        credential: StoreEntry.Iso,
    ) = when (this) {
        AllMandatoryClaimsMatchingResult -> emptyList()

        AllClaimsMatchingResult -> credential.issuerSigned.namespaces.orEmpty().entries.flatMap { namespace ->
            namespace.value.entries.map { MdocClaimReference(namespace.key, it.value.elementIdentifier) }
        }

        // each data element once, also if several claims queries select it, as an mdoc does not return a data element
        // twice in one name space (ISO/IEC 18013-5:2021, 8.3.2.1.2.2)
        is ClaimsQueryResults -> claimsQueryResults.map {
            it as DCQLClaimsQueryResult.IsoMdocResult
        }.map {
            MdocClaimReference(it.namespace, it.claimName)
        }.distinct()
    }

    private suspend fun createIsoPresentation(
        request: PresentationRequestParameters,
        isoPresentationParameters: Collection<IsoPresentationParameters>,
    ): CreatePresentationResult.DeviceResponse {
        suspend fun disclosePlainDocument(param: IsoPresentationParameters, keyMaterial: KeyMaterial) = param.credential
            .discloseRequestedClaims(param.claims, request, signers.deviceAuthDetached(keyMaterial))
            .getOrThrow()

        val plainDocuments = mutableListOf<Document>()
        val zkDocuments = mutableListOf<ZkDocument>()

        // One document after the other, each signed with its credential's key, if it is bound to one
        isoPresentationParameters.forEach { param ->
            val docRequestIds = param.docRequestId?.let { listOf(it.index.toUInt()) }
            if (!param.credential.isHolderBound()) {
                plainDocuments += param.discloseWithoutDeviceAuthentication(request).copy(docRequestIds = docRequestIds)
                return@forEach
            }
            val keyMaterial = holderKeyOf(param.credential)
            val zkMetadata = param.zkMetadata
            if (zkMetadata is ZkMetadata.IsoMdocZk) {
                mdocZkEngine.generate(request, param, keyMaterial, clock.now()).fold(
                    onSuccess = { zkDocuments += it.zkDocument.copy(docRequestIds = docRequestIds) },
                    onFailure = { error ->
                        if (zkMetadata.zkRequest.zkRequired) throw error
                        plainDocuments += disclosePlainDocument(param, keyMaterial).copy(docRequestIds = docRequestIds)
                    }
                )
            } else {
                plainDocuments += disclosePlainDocument(param, keyMaterial).copy(docRequestIds = docRequestIds)
            }
        }

        val extendedRequest = isoPresentationParameters.all { it.docRequestId != null }
        return CreatePresentationResult.DeviceResponse(
            deviceResponse = DeviceResponse(
                parsedVersion = if (extendedRequest) IsoConstants.VERSION_1_1 else IsoConstants.VERSION_1_0,
                // neither may be empty (ISO/IEC FDIS 18013-5:2026, 9.3)
                documents = plainDocuments.takeIf { it.isNotEmpty() }?.toTypedArray(),
                zkDocuments = zkDocuments.takeIf { it.isNotEmpty() }?.toTypedArray(),
                status = 0u
            ),
        )
    }


    // allows disclosure of attributes from different namespaces
    private suspend fun StoreEntry.Iso.discloseRequestedClaims(
        requestedClaims: Collection<MdocClaimReference>,
        request: PresentationRequestParameters,
        signDeviceAuthDetached: SignCoseDetachedFun<CoseHeaderMdoc, ByteArray>,
    ): KmmResult<Document> = catching {
        val disclosedIssuerSigned = discloseIssuerSigned(requestedClaims)

        val approvalDigest = request.qesApprovalDigest(encodedTransactionData = false)
        val deviceNamespaces = approvalDigest?.let { digest ->
            mapOf(
                at.asitplus.csc.bindings.QesApprovalBinding.NAMESPACE to DeviceSignedItemList(
                    listOf(
                        DeviceSignedItem(
                            key = at.asitplus.csc.bindings.QesApprovalBinding.DATA_ELEMENT_IDENTIFIER,
                            value = digest,
                        ),
                    ),
                ),
            )
        }.orEmpty()
        val deviceNameSpaces = DeviceNameSpaces(deviceNamespaces)
        issuerSigned.issuerAuth.payload?.deviceKeyInfo?.findUnauthorizedElements(deviceNameSpaces)
            ?.takeIf { it.isNotEmpty() }
            ?.let { throw PresentationException("The credential does not authorize its device key to sign $it") }
        val deviceNameSpaceBytes = ByteStringWrapper(deviceNameSpaces)
        val input = IsoDeviceSignatureInput(schemeIdentifier, deviceNameSpaceBytes)

        val sessionTranscript = request.calcIsoSessionTranscript()
            ?: throw PresentationException("calcIsoSessionTranscript not implemented")

        val deviceSignature = calculateIsoDeviceAuthenticationBytes(input, sessionTranscript).transform {
            calculateIsoDeviceSignature(it, signDeviceAuthDetached)
        }.getOrElse { e ->
            throw PresentationException(e)
        }

        Document(
            docType = schemeIdentifier,
            issuerSigned = disclosedIssuerSigned,
            deviceSigned = DeviceSigned(
                namespaces = deviceNameSpaceBytes,
                deviceAuth = DeviceAuth(
                    deviceSignature = deviceSignature
                )
            )
        )
    }

    /**
     * Presents a non-key-bound mdoc without `deviceSigned`, which "shall be absent" (ISO/IEC FDIS 18013-5:2026, 9.3.3),
     * as [createSdJwtPresentationWithoutKeyBinding] does for an SD-JWT VC without `cnf`: matching ensures that the
     * request does not require holder binding. Fails for transaction data, which do, and for a required ZK proof, which
     * [IsoMdocZkEngine] creates with the device key.
     */
    private fun IsoPresentationParameters.discloseWithoutDeviceAuthentication(
        request: PresentationRequestParameters,
    ): Document {
        if (!request.transactionData.isNullOrEmpty() || !request.qesApprovalTransactionData.isNullOrEmpty())
            throw PresentationException("Transaction data require holder binding, which the credential does not have")
        if ((zkMetadata as? ZkMetadata.IsoMdocZk)?.zkRequest?.zkRequired == true)
            throw PresentationException("A ZK proof requires holder binding, which the credential does not have")
        return Document(credential.schemeIdentifier, credential.discloseIssuerSigned(claims))
    }

    /** The issuer-signed items of [requestedClaims], also from different name spaces, with the `IssuerAuth`. */
    private fun StoreEntry.Iso.discloseIssuerSigned(
        requestedClaims: Collection<MdocClaimReference>,
    ): IssuerSigned = IssuerSigned.fromIssuerSignedLists(
        namespacedItems = requestedClaims.groupBy({ it.namespace }, { it.claimName }).mapValues { (namespace, names) ->
            IssuerSignedList(names.map { name ->
                discloseIssuedItem(namespace, name)
                    .mapFailure { PresentationException(it) }
                    .getOrThrow()
            })
        },
        issuerAuth = issuerSigned.issuerAuth,
    )

    private suspend fun createSdJwtPresentation(
        request: PresentationRequestParameters,
        validSdJwtCredential: StoreEntry.SdJwt,
        disclosures: Set<String>,
    ): CreatePresentationResult.SdJwt {
        val issuerSignedJwsSerialized = validSdJwtCredential.vcSerialized.substringBefore("~")
        val issuerSignedJws =
            catching { JwsCompact.Raw(issuerSignedJwsSerialized) }
                .getOrElse { throw PresentationException(it) }
        if (!validSdJwtCredential.isHolderBound())
            return createSdJwtPresentationWithoutKeyBinding(request, issuerSignedJws, disclosures)
        val digest = validSdJwtCredential.sdJwt.selectiveDisclosureAlgorithm?.toDigest() ?: Digest.SHA256
        val digestInput = SdJwtSigned.sdHashInput(validSdJwtCredential, disclosures)
        val keyBinding = createKeyBindingJws(request, digestInput, digest, holderKeyOf(validSdJwtCredential))
        val sdJwt = SdJwtSigned.presented(issuerSignedJws, disclosures, keyBinding)
        return CreatePresentationResult.SdJwt(sdJwt.serialize(), sdJwt)
    }

    /**
     * Presents an SD-JWT VC without `cnf` without a KB-JWT, which OpenID4VP 1.0 allows when the verifier doesn't
     * require holder binding (DCQL matching ensures that). Fails for transaction data, which require holder binding:
     * a DCQL response passes only those naming the credential's query, see [PresentationResponseCreator].
     */
    private fun createSdJwtPresentationWithoutKeyBinding(
        request: PresentationRequestParameters,
        issuerSignedJws: JwsCompact.Raw,
        disclosures: Set<String>,
    ): CreatePresentationResult.SdJwt {
        if (!request.transactionData.isNullOrEmpty())
            throw PresentationException("Transaction data require holder binding, which the credential does not have")
        // Serialized like an issued SD-JWT: the issuer-signed JWT and the disclosures, no KB-JWT
        val sdJwt = SdJwtSigned.issued(issuerSignedJws, disclosures.toList())
        return CreatePresentationResult.SdJwt(sdJwt.serialize(), sdJwt)
    }

    /**
     * The serialized disclosures exactly as issued, whose digests match (RFC 9901, 4.2.3), of the claims DCQL selected,
     * with their ancestors and sub-claims, see [SdJwtDecoded.disclosuresFor]. The claims were selected on
     * [SdJwtDecoded.reconstructedJsonObject] (see [at.asitplus.wallet.lib.data.CredentialToJsonConverter]), so their
     * positions are those of [SdJwtDecoded.disclosuresByPath].
     */
    private suspend fun StoreEntry.SdJwt.loadDisclosures(
        disclosedAttributes: DCQLCredentialQueryMatchingResult,
    ): Set<String> = when (disclosedAttributes) {
        AllMandatoryClaimsMatchingResult -> emptySet()
        AllClaimsMatchingResult -> decodedOrThrow().validDisclosures.keys
        is ClaimsQueryResults -> decodedOrThrow().disclosuresFor(disclosedAttributes.selectedClaims())
    }

    private suspend fun StoreEntry.SdJwt.decodedOrThrow(): SdJwtDecoded =
        catchingUnwrapped { decoded() }.getOrElse { throw PresentationException(it) }

    /**
     * The concrete positions of the claims DCQL selected, each element of an array on its own, so that the elements
     * not matching `values` are treated as if they did not exist (OpenID4VP 1.0, 6.4.1).
     */
    private fun ClaimsQueryResults.selectedClaims() = claimsQueryResults.flatMap { result ->
        (result as DCQLClaimsQueryResult.JsonResult).selectedClaims.map { it.path }
    }

    private suspend fun createKeyBindingJws(
        request: PresentationRequestParameters,
        hashInput: String,
        digest: Digest,
        keyMaterial: KeyMaterial,
    ): JwsCompact<JwsHeaderRfc7515, KeyBindingJws> = signers.keyBinding(keyMaterial)(
        JwsContentTypeConstants.KB_JWT,
        KeyBindingJws(
            issuedAt = clock.now().truncateToSeconds(),
            audience = request.audience,
            challenge = request.nonce,
            sdHash = digest.digest(hashInput.encodeToByteArray()),
            transactionDataHashes = request.transactionData?.hash(request.transactionDataHashesAlgorithm),
            transactionDataHashesAlgorithmString = request.transactionDataHashesAlgorithm?.toIanaName(),
            qesApproval = request.qesApprovalDigest(encodedTransactionData = true),
        ),
        KeyBindingJws.serializer(),
    ).getOrElse {
        throw PresentationException(it)
    }

    /**
     * Computes qesApproval when a qesApprovalRequest is present, following the approved decisions in
     * csc-data-classes/STANDARDS_CONFLICTS.md.
     *
     * DCQL response creation supplies the approval selected for this submission in qesApprovalTransactionData,
     * or an empty list when the submission does not authorize QES. Direct callers default to transactionData.
     * The single-approval limit applies to this presentation, not to the complete DCQL request.
     *
     * For mdoc, use the supported algorithm identified by the request's hashAlgorithmOID, following ETSI TS 119 432
     * V1.3.1 B.6.3. This intentionally differs from CSC Data Model Bindings 1.0.0 section 7.2.1.1's fixed SHA-256.
     *
     * Preserve the approved CSC format-specific hash input: mdoc hashes the original decoded UTF-8 JSON bytes;
     * SD-JWT VC hashes the UTF-8 bytes of the original base64url transaction_data text, following CSC Data Model
     * Bindings 1.0.0 section 7.2.1.2. The SD-JWT input intentionally differs from ETSI 119 432 B.6.3's UTF-8 JSON input.
     * Parsing is only used to identify the request and its algorithm; never reserialize JSON before hashing.
     */
    private suspend fun PresentationRequestParameters.qesApprovalDigest(encodedTransactionData: Boolean): ByteArray? {
        val matching = (qesApprovalTransactionData ?: transactionData).orEmpty().mapNotNull { transactionData ->
            val decoded = transactionData.content.decodeToByteArray(Base64UrlStrict)
            val json = Json.parseToJsonElement(decoded.decodeToString()).jsonObject
            if (json["type"]?.jsonPrimitive?.content != QesApprovalRequest.TYPE) {
                null
            } else {
                val request = Json.decodeFromJsonElement(QesApprovalRequest.serializer(), json)
                Triple(transactionData.content, decoded, request)
            }
        }
        if (matching.size > 1) throw PresentationException("Only one qesApprovalRequest may be presented")
        val (encoded, decoded, approvalRequest) = matching.singleOrNull() ?: return null
        val digest = approvalRequest.hashAlgorithmOid.toDigest()
            ?: throw PresentationException("Unsupported qesApproval hash algorithm ${approvalRequest.hashAlgorithmOid}")
        val input = if (encodedTransactionData) encoded.encodeToByteArray() else decoded
        return digest.digest(input)
    }

    /**
     * Creates a [VerifiablePresentation] with the given [validCredentials], signed with the key they are all bound to,
     * failing if they are bound to different keys or to none.
     *
     * Note: The caller is responsible that only valid credentials are passed to this function!
     */
    suspend fun createVcPresentation(
        validCredentials: List<StoreEntry.Vc>,
        request: PresentationRequestParameters,
    ): CreatePresentationResult.VcJwsPresentationData {
        val keyMaterial = holderKeyOf(
            validCredentials.firstOrNull() ?: throw PresentationException("No credentials to present")
        )
        if (validCredentials.any { it.holderKey()?.equalsCryptographically(keyMaterial.publicKey) != true })
            throw PresentationException("A credential is not bound to the key of the presentation")
        val presentation = signers.verifiablePresentation(keyMaterial)(
            JwsContentTypeConstants.JWT,
            VerifiablePresentation(validCredentials.map { it.vcSerialized }).toJws(
                request.nonce,
                keyMaterial.publicKey.didEncoded,
                request.audience
            ),
            VerifiablePresentationJws.serializer(),
        ).getOrElse {
            throw PresentationException(it)
        }
        return CreatePresentationResult.VpJws(presentation.toString(), presentation)
    }
}

/** Decodes this OID as a digest algorithm identifier, or `null` if no installed provider knows it. */
@OptIn(SignumInternals::class) // Signum 4 keeps Digest.Unknown internal, unlike SignatureAlgorithm.Unknown
private fun ObjectIdentifier.toDigest(): Digest? =
    catchingUnwrapped { Digest.fromAsn1(X509AlgorithmIdentifier(this, null)) }.getOrNull()
        ?.takeUnless { it is Digest.Unknown }
