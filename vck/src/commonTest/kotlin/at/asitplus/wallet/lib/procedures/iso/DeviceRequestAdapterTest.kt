package at.asitplus.wallet.lib.procedures.iso

import at.asitplus.iso.AlternativeDataElementsSet
import at.asitplus.iso.CoseHeaderMdoc
import at.asitplus.iso.DeviceAuth
import at.asitplus.iso.DeviceNameSpaces
import at.asitplus.iso.DeviceRequest
import at.asitplus.iso.DeviceRequestInfo
import at.asitplus.iso.DeviceSigned
import at.asitplus.iso.DocRequest
import at.asitplus.iso.DocRequestId
import at.asitplus.iso.DocRequestInfo
import at.asitplus.iso.DocRequestSubmissionOption
import at.asitplus.iso.Document
import at.asitplus.iso.ElementReference
import at.asitplus.iso.IsoConstants
import at.asitplus.iso.IssuerSigned
import at.asitplus.iso.ItemsRequest
import at.asitplus.iso.ItemsRequestList
import at.asitplus.iso.MobileSecurityObject
import at.asitplus.iso.SingleItemsRequest
import at.asitplus.iso.UseCase
import at.asitplus.iso.ZkRequest
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.pki.extn.AuthorityKeyIdentifier
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.DummyCredentialDataProvider
import at.asitplus.wallet.lib.agent.EphemeralKeyWithSelfSignedCert
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.Issuer
import at.asitplus.wallet.lib.agent.IssuerAgent
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.agent.RandomSource
import at.asitplus.wallet.lib.agent.SubjectCredentialStore
import at.asitplus.wallet.lib.agent.ZkMetadata
import at.asitplus.wallet.lib.cbor.certificateChain
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_DATE_OF_BIRTH
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_FAMILY_NAME
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_GIVEN_NAME
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.ISO_MDOC
import at.asitplus.wallet.lib.data.MdocClaimReference
import at.asitplus.wallet.lib.data.VerifiableCredentialSdJwt
import at.asitplus.wallet.lib.data.rfc3986.toUri
import at.asitplus.wallet.lib.validation.CheckOutcome
import at.asitplus.wallet.lib.validation.CredentialTrustScope
import at.asitplus.wallet.lib.validation.CredentialTrustScopes
import at.asitplus.wallet.lib.validation.CredentialValidationInput
import at.asitplus.wallet.lib.validation.CredentialValidator
import at.asitplus.wallet.lib.validation.StatusPolicy
import at.asitplus.wallet.lib.validation.TrustPolicy
import at.asitplus.wallet.lib.validation.ValidatedCredential
import at.asitplus.wallet.lib.validation.ValidatedPresentation
import at.asitplus.wallet.lib.validation.ValidationPolicy
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.serialization.encodeToByteArray
import kotlin.random.Random
import kotlin.time.Duration.Companion.minutes

val DeviceRequestAdapterTest by matrixSuite {
    val namespace = AtomicAttribute2023.isoNamespace

    fun element(name: String) = ElementReference(namespace, name)

    fun docRequest(
        vararg elements: String,
        docType: String = AtomicAttribute2023.isoDocType,
        requestInfo: DocRequestInfo? = null,
    ) = DocRequest(
        ByteStringWrapper(
            ItemsRequest(
                docType = docType,
                namespaces = mapOf(namespace to ItemsRequestList(elements.map { SingleItemsRequest(it, false) })),
                requestInfo = requestInfo,
            )
        )
    )

    /** A request for [docRequests], with [useCases] in version 1.1, or without in version 1.0. */
    fun deviceRequest(vararg docRequests: DocRequest, useCases: List<UseCase>? = null) = DeviceRequest(
        parsedVersion = if (useCases == null) IsoConstants.VERSION_1_0 else IsoConstants.VERSION_1_1,
        docRequests = arrayOf(*docRequests),
        deviceRequestInfo = useCases?.let { ByteStringWrapper(DeviceRequestInfo(useCases = it)) },
    )

    fun useCase(mandatory: Boolean, vararg documentSets: List<Int>) =
        UseCase(mandatory = mandatory, documentSets = documentSets.map { set -> set.map { it.toUInt() } })

    /** An mdoc of [AtomicAttribute2023], issued with all its data elements, signed with [issuerKey]. */
    suspend fun issued(issuerKey: KeyMaterial? = null): IssuerSigned = IssuerAgent(
        keyMaterial = issuerKey ?: EphemeralKeyWithoutCert(),
        identifier = "https://issuer.example.com/".toUri(),
        randomSource = RandomSource.Default,
    ).issueCredential(
        DummyCredentialDataProvider.getCredential(
            subjectPublicKey = EphemeralKeyWithoutCert().publicKey,
            credentialScheme = AtomicAttribute2023,
            representation = ISO_MDOC,
        ).getOrThrow()
    ).getOrThrow().shouldBeInstanceOf<Issuer.IssuedCredential.Iso>().issuerSigned

    /**
     * A document of [issuerSigned] that returns only the data elements [elements], issuer-signed, as accepted by a
     * verifier not checking issuer trust, which vouches for the whole `x5chain`, see [ValidatedCredential.issuerChain].
     */
    fun document(
        issuerSigned: IssuerSigned,
        vararg elements: String,
        docType: String = AtomicAttribute2023.isoDocType,
    ) = ValidatedPresentation.MdocDocument(
        document = Document(
            docType = docType,
            issuerSigned = IssuerSigned.fromIssuerSignedItems(
                namespacedItems = mapOf(
                    namespace to issuerSigned.namespaces.orEmpty().getValue(namespace).entries
                        .map { it.value }.filter { it.elementIdentifier in elements }
                ),
                issuerAuth = issuerSigned.issuerAuth,
            ),
            deviceSigned = DeviceSigned(
                namespaces = ByteStringWrapper(DeviceNameSpaces(mapOf())),
                deviceAuth = DeviceAuth(),
            ),
        ),
        credential = ValidatedCredential.IsoMdoc(issuerSigned, issuerSigned.issuerAuth.certificateChain()),
    )

    /** A stored mdoc of [issuerSigned], of [docType]. */
    fun stored(issuerSigned: IssuerSigned, docType: String = AtomicAttribute2023.isoDocType) =
        SubjectCredentialStore.StoreEntry.Iso(issuerSigned = issuerSigned, schemeIdentifier = docType)

    /** A stored SD-JWT, which no document request matches. */
    fun storedSdJwt() = SubjectCredentialStore.StoreEntry.SdJwt(
        vcSerialized = "",
        sdJwt = VerifiableCredentialSdJwt(verifiableCredentialType = AtomicAttribute2023.sdJwtType),
        disclosures = mapOf(),
        schemeIdentifier = AtomicAttribute2023.sdJwtType,
    )

    fun option(credential: SubjectCredentialStore.StoreEntry, vararg elements: String) =
        DocRequestSubmissionOption(credential, elements.map { element(it) })

    "holder credentials" - {
        "select matches each credential, keeping a failure for each one that does not match" {
            val issuerSigned = issued()
            val request = deviceRequest(docRequest(CLAIM_GIVEN_NAME), docRequest(CLAIM_DATE_OF_BIRTH))
            val credentials = listOf(stored(issuerSigned, docType = "org.example.other"), stored(issuerSigned))

            val result = DeviceRequestAdapter(request).select(credentials)

            result.apply {
                docRequestMatchingResults.mapValues { (_, results) -> results.map { it.isSuccess } } shouldBe mapOf(
                    DocRequestId(0) to listOf(false, true),
                    DocRequestId(1) to listOf(false, true),
                )
                docRequestMatches.mapValues { (_, matches) -> matches.map { it.second.disclosedElements } } shouldBe
                        mapOf(
                            DocRequestId(0) to listOf(listOf(element(CLAIM_GIVEN_NAME))),
                            DocRequestId(1) to listOf(listOf(element(CLAIM_DATE_OF_BIRTH))),
                        )
            }
        }

        "select keeps a failure for a credential that is not an ISO mdoc" {
            val issuerSigned = issued()
            val request = deviceRequest(docRequest(CLAIM_GIVEN_NAME))
            val credentials = listOf(storedSdJwt(), stored(issuerSigned))

            val result = DeviceRequestAdapter(request).select(credentials)

            result.apply {
                docRequestMatchingResults.getValue(DocRequestId(0)).map { it.isSuccess } shouldBe listOf(false, true)
                docRequestMatches.getValue(DocRequestId(0)).map { it.first } shouldBe listOf(1u)
            }
        }

        "select discloses the values of the matched data elements" {
            val issuerSigned = issued()
            val request = deviceRequest(docRequest(CLAIM_GIVEN_NAME))

            val result = DeviceRequestAdapter(request).select(listOf(stored(issuerSigned)))

            result.docRequestMatches.getValue(DocRequestId(0)).single().second
                .disclosedItems.getValue(element(CLAIM_GIVEN_NAME)) shouldBe
                    issuerSigned.namespaces.orEmpty().getValue(namespace).entries
                        .map { it.value }.single { it.elementIdentifier == CLAIM_GIVEN_NAME }
        }
    }

    "holder submissions" - {
        "the parameters are in the order of the document requests, with the ZK metadata of their zkRequest" {
            val credential = stored(issued())
            val zkRequest = ZkRequest(zkRequired = false, systemSpecs = listOf())
            val request = deviceRequest(
                docRequest(CLAIM_GIVEN_NAME),
                docRequest(CLAIM_DATE_OF_BIRTH, requestInfo = DocRequestInfo(zkRequest = zkRequest)),
            )
            val submission = mapOf(
                DocRequestId(1) to listOf(option(credential, CLAIM_DATE_OF_BIRTH)),
                DocRequestId(0) to listOf(option(credential, CLAIM_GIVEN_NAME)),
            )

            val parameters = DeviceRequestAdapter(request).createPresentationParameters(submission)

            parameters.getOrThrow().map { it.claims to it.zkMetadata } shouldBe listOf(
                listOf(MdocClaimReference(namespace, CLAIM_GIVEN_NAME)) to null,
                listOf(MdocClaimReference(namespace, CLAIM_DATE_OF_BIRTH)) to ZkMetadata.IsoMdocZk(zkRequest),
            )
        }

        "a document request submitted without a credential is rejected" {
            val request = deviceRequest(docRequest(CLAIM_GIVEN_NAME))
            val submission = mapOf(DocRequestId(0) to listOf<DocRequestSubmissionOption<SubjectCredentialStore.StoreEntry>>())

            val parameters = DeviceRequestAdapter(request).createPresentationParameters(submission)

            parameters.isFailure shouldBe true
        }

        "a document request is submitted with one credential" {
            val credential = stored(issued())
            val request = deviceRequest(docRequest(CLAIM_GIVEN_NAME))
            val submission = mapOf(
                DocRequestId(0) to listOf(option(credential, CLAIM_GIVEN_NAME), option(credential, CLAIM_GIVEN_NAME))
            )

            val parameters = DeviceRequestAdapter(request).createPresentationParameters(submission)

            parameters.isFailure shouldBe true
        }

        "a document request is submitted with several credentials if a unique document set is not required" {
            val credential = stored(issued())
            val request = deviceRequest(
                docRequest(CLAIM_GIVEN_NAME, requestInfo = DocRequestInfo(uniqueDocSetRequired = false))
            )
            val submission = mapOf(
                DocRequestId(0) to listOf(option(credential, CLAIM_GIVEN_NAME), option(credential, CLAIM_GIVEN_NAME))
            )

            val parameters = DeviceRequestAdapter(request).createPresentationParameters(submission)

            parameters.getOrThrow().size shouldBe 2
        }

        "a credential that is not an ISO mdoc is rejected" {
            val request = deviceRequest(docRequest(CLAIM_GIVEN_NAME))
            val submission = mapOf(DocRequestId(0) to listOf(option(storedSdJwt(), CLAIM_GIVEN_NAME)))

            val parameters = DeviceRequestAdapter(request).createPresentationParameters(submission)

            parameters.isFailure shouldBe true
        }

        "a submission not satisfying the use cases is rejected" {
            val credential = stored(issued())
            val request = deviceRequest(docRequest(CLAIM_GIVEN_NAME), docRequest(CLAIM_DATE_OF_BIRTH))
            val submission = mapOf(DocRequestId(0) to listOf(option(credential, CLAIM_GIVEN_NAME)))

            val parameters = DeviceRequestAdapter(request).createPresentationParameters(submission)

            parameters.isFailure shouldBe true
        }
    }

    "document requests" - {
        "a document returning every requested data element answers the request" {
            val issuerSigned = issued()
            val request = deviceRequest(docRequest(CLAIM_GIVEN_NAME, CLAIM_FAMILY_NAME))
            val documents = listOf(document(issuerSigned, CLAIM_GIVEN_NAME, CLAIM_FAMILY_NAME))

            val outcome = DeviceRequestAdapter(request).checkAcceptedDocuments(documents)

            outcome shouldBe CheckOutcome.Passed
        }

        "a document withholding a requested data element does not answer the request" {
            val issuerSigned = issued()
            val request = deviceRequest(docRequest(CLAIM_GIVEN_NAME, CLAIM_FAMILY_NAME))
            val documents = listOf(document(issuerSigned, CLAIM_GIVEN_NAME))

            val outcome = DeviceRequestAdapter(request).checkAcceptedDocuments(documents)

            outcome.shouldBeInstanceOf<CheckOutcome.Failed>()
        }

        "a document of another docType does not answer the request" {
            val issuerSigned = issued()
            val request = deviceRequest(docRequest(CLAIM_GIVEN_NAME))
            val documents = listOf(document(issuerSigned, CLAIM_GIVEN_NAME, docType = "org.example.other"))

            val outcome = DeviceRequestAdapter(request).checkAcceptedDocuments(documents)

            outcome.shouldBeInstanceOf<CheckOutcome.Failed>()
        }

        "two requests of one docType need two documents" {
            val issuerSigned = issued()
            val request = deviceRequest(docRequest(CLAIM_GIVEN_NAME), docRequest(CLAIM_GIVEN_NAME))
            val documents = listOf(document(issuerSigned, CLAIM_GIVEN_NAME))

            val outcome = DeviceRequestAdapter(request).checkAcceptedDocuments(documents)

            outcome.shouldBeInstanceOf<CheckOutcome.Failed>()
        }

        "documents are assigned to requests regardless of their order" {
            val issuerSigned = issued()
            val request = deviceRequest(docRequest(CLAIM_GIVEN_NAME), docRequest(CLAIM_GIVEN_NAME, CLAIM_FAMILY_NAME))
            val documents = listOf(
                document(issuerSigned, CLAIM_GIVEN_NAME, CLAIM_FAMILY_NAME),
                document(issuerSigned, CLAIM_GIVEN_NAME),
            )

            val outcome = DeviceRequestAdapter(request).checkAcceptedDocuments(documents)

            outcome shouldBe CheckOutcome.Passed
        }

        "documents of other requests do not answer a request of another docType" {
            val issuerSigned = issued()
            val request = deviceRequest(
                docRequest(CLAIM_GIVEN_NAME),
                docRequest(CLAIM_GIVEN_NAME, docType = "org.example.other"),
            )
            val documents = listOf(document(issuerSigned, CLAIM_GIVEN_NAME), document(issuerSigned, CLAIM_GIVEN_NAME))

            val outcome = DeviceRequestAdapter(request).checkAcceptedDocuments(documents)

            outcome.shouldBeInstanceOf<CheckOutcome.Failed>()
        }
    }

    "alternative data elements" - {
        val alternatives = DocRequestInfo(
            alternativeDataElements = listOf(
                AlternativeDataElementsSet(
                    element(CLAIM_GIVEN_NAME),
                    listOf(listOf(element(CLAIM_FAMILY_NAME), element(CLAIM_DATE_OF_BIRTH)))
                )
            )
        )

        "a document returning an alternative element set instead of the requested data element answers the request" {
            val issuerSigned = issued()
            val request = deviceRequest(docRequest(CLAIM_GIVEN_NAME, requestInfo = alternatives))
            val documents = listOf(document(issuerSigned, CLAIM_FAMILY_NAME, CLAIM_DATE_OF_BIRTH))

            val outcome = DeviceRequestAdapter(request).checkAcceptedDocuments(documents)

            outcome shouldBe CheckOutcome.Passed
        }

        "a document returning only a part of an alternative element set does not answer the request" {
            val issuerSigned = issued()
            val request = deviceRequest(docRequest(CLAIM_GIVEN_NAME, requestInfo = alternatives))
            val documents = listOf(document(issuerSigned, CLAIM_FAMILY_NAME))

            val outcome = DeviceRequestAdapter(request).checkAcceptedDocuments(documents)

            outcome.shouldBeInstanceOf<CheckOutcome.Failed>()
        }
    }

    "issuer identifiers" - {
        val authorityKeyIdentifier = Random.nextBytes(20)

        /** An issuer key whose certificate is issued under the requested authority. */
        suspend fun issuerKey() = EphemeralKeyWithSelfSignedCert(
            extensions = listOf(
                AuthorityKeyIdentifier(keyIdentifier = authorityKeyIdentifier)
            )
        )
        val request = deviceRequest(
            docRequest(
                CLAIM_GIVEN_NAME,
                requestInfo = DocRequestInfo(issuerIdentifiers = listOf(authorityKeyIdentifier)),
            )
        )

        "a document answers the document requests it names" - {
            data class Named(val docRequestIds: List<UInt>, val passes: Boolean)
            listOf(
                Named(listOf(0u), passes = true),
                Named(listOf(1u), passes = false),
                Named(listOf(0u, UInt.MAX_VALUE), passes = false),
            ).asData(nameFn = { "${it.docRequestIds}" }) test { named ->
                val document = document(issued(issuerKey()), CLAIM_GIVEN_NAME)
                    .let { it.copy(document = it.document.copy(docRequestIds = named.docRequestIds)) }

                val outcome = DeviceRequestAdapter(request).checkAcceptedDocuments(listOf(document))

                (outcome == CheckOutcome.Passed) shouldBe named.passes
            }
        }

        "a document of an mdoc issued under a requested authority answers the request" {
            val documents = listOf(document(issued(issuerKey()), CLAIM_GIVEN_NAME))

            val outcome = DeviceRequestAdapter(request).checkAcceptedDocuments(documents)

            outcome shouldBe CheckOutcome.Passed
        }

        "a document of an mdoc issued under another authority does not answer the request" {
            val documents = listOf(document(issued(EphemeralKeyWithSelfSignedCert()), CLAIM_GIVEN_NAME))

            val outcome = DeviceRequestAdapter(request).checkAcceptedDocuments(documents)

            outcome.shouldBeInstanceOf<CheckOutcome.Failed>()
        }

        /** A document of [issuerSigned], accepted by a verifier that trusts its signing certificate itself. */
        suspend fun trustingSigner(issuerSigned: IssuerSigned): ValidatedPresentation.MdocDocument {
            val signer = issuerSigned.issuerAuth.certificateChain().shouldNotBeNull().first()
            val validator = CredentialValidator(
                trustAnchors = CredentialTrustScopes(
                    CredentialTrustScope(
                        credentialIdentifiers = setOf(AtomicAttribute2023.isoDocType),
                        source = "signer",
                        issuance = { setOf(signer) },
                        status = { setOf() },
                    )
                ),
            )
            val credential = validator.validate(
                input = CredentialValidationInput.IsoMdoc(coseCompliantSerializer.encodeToByteArray(issuerSigned)),
                policy = ValidationPolicy(TrustPolicy.RequireAuthorizedSigner, StatusPolicy.Skip, 5.minutes, true),
            ).credential.shouldBeInstanceOf<ValidatedCredential.IsoMdoc>()
            return document(issuerSigned, CLAIM_GIVEN_NAME).copy(credential = credential)
        }

        "a document of an mdoc whose trusted signing certificate is issued under a requested authority answers it" {
            val documents = listOf(trustingSigner(issued(issuerKey())))

            val outcome = DeviceRequestAdapter(request).checkAcceptedDocuments(documents)

            outcome shouldBe CheckOutcome.Passed
        }

        "a certificate transported with a trusted signing certificate does not answer the request" {
            val issued = issued(EphemeralKeyWithSelfSignedCert())
            val issuerAuth = issued.issuerAuth
            // The x5chain is in the unprotected header, i.e. not signed, so anyone can add a certificate issued under
            // the requested authority to it. Messages can't be assembled from parts, so we replace the unprotected
            // header in the encoded message, keeping protected header, payload and signature.
            val (protectedHeader, _, payload, signature) =
                CborRaw.deserialize(issuerAuth.encodeToByteArray()).untagged.items()
            val unprotectedHeader = coseCompliantSerializer.encodeToByteArray(
                CoseHeaderMdoc(
                    certificateChain = issuerAuth.header.certificateChain.orEmpty() +
                            issuerKey().getCertificate().shouldNotBeNull().asn1.toDer()
                )
            )
            val issuerSigned = IssuerSigned.fromIssuerSignedItems(
                namespacedItems = issued.namespaces.orEmpty()
                    .mapValues { namespace -> namespace.value.entries.map { it.value } },
                issuerAuth = CoseSign1<CoseHeaderMdoc, MobileSecurityObject>(
                    byteArrayOf(0x84.toByte()) + protectedHeader.encoded + unprotectedHeader +
                            payload.encoded + signature.encoded
                ),
            )
            val documents = listOf(trustingSigner(issuerSigned))

            val outcome = DeviceRequestAdapter(request).checkAcceptedDocuments(documents)

            outcome.shouldBeInstanceOf<CheckOutcome.Failed>()
        }
    }

    "use cases" - {
        "a document set of each mandatory use case satisfies the request, in any option" {
            val issuerSigned = issued()
            val request = deviceRequest(
                docRequest(CLAIM_GIVEN_NAME),
                docRequest(CLAIM_DATE_OF_BIRTH, docType = "org.example.other"),
                useCases = listOf(useCase(mandatory = true, listOf(1), listOf(0))),
            )
            val documents = listOf(document(issuerSigned, CLAIM_GIVEN_NAME))

            val outcome = DeviceRequestAdapter(request).checkAcceptedDocuments(documents)

            outcome shouldBe CheckOutcome.Passed
        }

        "an optional use case alone does not satisfy a request with a mandatory one" {
            val issuerSigned = issued()
            val request = deviceRequest(
                docRequest(CLAIM_GIVEN_NAME, docType = "org.example.other"),
                docRequest(CLAIM_GIVEN_NAME),
                useCases = listOf(useCase(mandatory = true, listOf(0)), useCase(mandatory = false, listOf(1))),
            )
            val documents = listOf(document(issuerSigned, CLAIM_GIVEN_NAME))

            val outcome = DeviceRequestAdapter(request).checkAcceptedDocuments(documents)

            outcome.shouldBeInstanceOf<CheckOutcome.Failed>()
        }

        "one of optional use cases satisfies a request without a mandatory one" {
            val issuerSigned = issued()
            val request = deviceRequest(
                docRequest(CLAIM_GIVEN_NAME, docType = "org.example.other"),
                docRequest(CLAIM_GIVEN_NAME),
                useCases = listOf(useCase(mandatory = false, listOf(0)), useCase(mandatory = false, listOf(1))),
            )
            val documents = listOf(document(issuerSigned, CLAIM_GIVEN_NAME))

            val outcome = DeviceRequestAdapter(request).checkAcceptedDocuments(documents)

            outcome shouldBe CheckOutcome.Passed
        }

        "a document beyond one document set per use case fails" {
            val issuerSigned = issued()
            val request = deviceRequest(
                docRequest(CLAIM_GIVEN_NAME),
                docRequest(CLAIM_DATE_OF_BIRTH),
                useCases = listOf(
                    useCase(mandatory = true, listOf(0), listOf(1)),
                    useCase(mandatory = true, listOf(1)),
                ),
            )
            val documents = listOf(
                document(issuerSigned, CLAIM_GIVEN_NAME, CLAIM_DATE_OF_BIRTH),
                document(issuerSigned, CLAIM_DATE_OF_BIRTH),
            )

            val outcome = DeviceRequestAdapter(request).checkAcceptedDocuments(documents)

            outcome.shouldBeInstanceOf<CheckOutcome.Failed>()
        }

        "use cases satisfiable only by several document sets of one of them are not satisfied" {
            val issuerSigned = issued()
            val request = deviceRequest(
                docRequest(CLAIM_GIVEN_NAME),
                docRequest(CLAIM_DATE_OF_BIRTH),
                useCases = listOf(
                    useCase(mandatory = true, listOf(0), listOf(1)),
                    useCase(mandatory = true, listOf(0, 1)),
                ),
            )
            val documents = listOf(
                document(issuerSigned, CLAIM_GIVEN_NAME),
                document(issuerSigned, CLAIM_DATE_OF_BIRTH),
            )

            val outcome = DeviceRequestAdapter(request).checkAcceptedDocuments(documents)

            outcome.shouldBeInstanceOf<CheckOutcome.Failed>()
        }
    }
}
