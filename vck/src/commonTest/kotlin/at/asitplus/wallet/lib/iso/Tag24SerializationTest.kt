package at.asitplus.wallet.lib.iso

import at.asitplus.catching
import at.asitplus.catchingUnwrapped
import at.asitplus.iso.CoseHeaderMdoc
import at.asitplus.iso.DeviceAuth
import at.asitplus.iso.DeviceKeyInfo
import at.asitplus.iso.DeviceNameSpaces
import at.asitplus.iso.DeviceSigned
import at.asitplus.iso.DeviceSignedItem
import at.asitplus.iso.DeviceSignedItemList
import at.asitplus.iso.DocRequest
import at.asitplus.iso.ElementValue
import at.asitplus.iso.IssuerAuthSerializer
import at.asitplus.iso.IssuerSigned
import at.asitplus.iso.IssuerSignedItem
import at.asitplus.iso.IssuerSignedItemSerializer
import at.asitplus.iso.ItemsRequest
import at.asitplus.iso.ItemsRequestList
import at.asitplus.iso.MobileSecurityObject
import at.asitplus.iso.SingleItemsRequest
import at.asitplus.iso.ValidityInfo
import at.asitplus.iso.ValueDigest
import at.asitplus.iso.ValueDigestList
import at.asitplus.signum.indispensable.cosef.CoseEllipticCurve
import at.asitplus.signum.indispensable.cosef.CoseKey
import at.asitplus.signum.indispensable.cosef.CoseKeyParams
import at.asitplus.signum.indispensable.cosef.CoseKeyType
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.io.Base16Strict
import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapperSerializer
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.DummyCredentialDataProvider.issueIsoMdoc
import at.asitplus.wallet.lib.agent.EphemeralKeyWithSelfSignedCert
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.Issuer
import at.asitplus.wallet.lib.agent.IssuerAgent
import at.asitplus.wallet.lib.agent.RandomSource
import at.asitplus.wallet.lib.cbor.SignCose
import at.asitplus.wallet.lib.cbor.SignCoseDetached
import at.asitplus.wallet.lib.data.rfc3986.toUri
import io.github.z4kn4fein.semver.Version
import io.kotest.assertions.withClue
import io.kotest.matchers.collections.shouldHaveAtLeastSize
import io.kotest.matchers.maps.shouldNotBeEmpty
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContainOnlyOnce
import io.kotest.matchers.string.shouldStartWith
import io.kotest.matchers.types.shouldBeInstanceOf
import io.matthewnelson.encoding.base16.Base16
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray
import kotlin.random.Random
import kotlin.time.Clock

/**
 * Test correct appending tag 24 (in hex `D818`) for certain data structures,
 * as defined by ISO/IEC 18013-5:2021
 */
@OptIn(ExperimentalSerializationApi::class)
val Tag24SerializationTest by matrixSuite {

    "DeviceSigned" {
        val input = DeviceSigned(
            namespaces = ByteStringWrapper(
                DeviceNameSpaces(
                    mapOf(
                        "iso.namespace" to DeviceSignedItemList(
                            listOf(
                                DeviceSignedItem("name", ElementValue.text("foo")),
                                DeviceSignedItem("date", ElementValue.text("bar"))
                            )
                        )
                    )
                )
            ),
            deviceAuth = DeviceAuth(
                deviceSignature = withoutTag24 {
                    SignCoseDetached<CoseHeaderMdoc, ByteArray>(EphemeralKeyWithoutCert(), CoseHeaderMdoc)(
                        type = null,
                        payload = byteArrayOf(),
                        serializer = ByteArraySerializer(),
                    ).getOrThrow()
                }.received()
            )
        )

        val serialized = coseCompliantSerializer.encodeToByteArray(input)

        serialized.encodeToString(Base16(true)).shouldContainOnlyOnce("D818")
        coseCompliantSerializer.decodeFromByteArray<DeviceSigned>(serialized) shouldBe input
    }

    "DocRequest" {
        val input = DocRequest(
            itemsRequest = ByteStringWrapper(
                ItemsRequest(
                    docType = "docType",
                    namespaces = mapOf("namespace" to ItemsRequestList(listOf(SingleItemsRequest("name", false)))),
                )
            ),
        )

        val serialized = coseCompliantSerializer.encodeToByteArray(input)

        serialized.encodeToString(Base16(true)).shouldContainOnlyOnce("D818")
        coseCompliantSerializer.decodeFromByteArray<DocRequest>(serialized) shouldBe input
    }

    "IssuerSigned" {
        val issuerAuth = issuerAuth()
        val input = IssuerSigned.fromIssuerSignedItems(
            namespacedItems = mapOf(
                "org.iso.something" to listOf(issuerSignedItem())
            ),
            issuerAuth = issuerAuth
        )

        val serialized = coseCompliantSerializer.encodeToByteArray(input)

        serialized.encodeToString(Base16(true)).shouldContainOnlyOnce("D818")
        coseCompliantSerializer.decodeFromByteArray<IssuerSigned>(serialized) shouldBe input
    }

    "IssuerSigned from IssuerAgent" {
        val holderKeyMaterial = EphemeralKeyWithSelfSignedCert()
        val issuer = IssuerAgent(
            keyMaterial = EphemeralKeyWithSelfSignedCert(),
            identifier = "https://issuer.example.com/".toUri(),
            randomSource = RandomSource.Default
        )
        val issuedCredential = issueIsoMdoc(issuer, holderKeyMaterial)
            .shouldBeInstanceOf<Issuer.IssuedCredential.Iso>()

        val numberOfClaims = issuedCredential.issuerSigned.namespaces
            .shouldNotBeNull()
            .shouldNotBeEmpty()
            .entries.fold(0) { acc, entry ->
                acc + entry.value.entries.size
            }
        val serialized =
            coseCompliantSerializer.encodeToByteArray(issuedCredential.issuerSigned).encodeToString(Base16Strict)
        withClue(serialized) {
            // add 1 for MSO in IssuerAuth
            "D818".toRegex().findAll(serialized).toList().shouldHaveAtLeastSize(numberOfClaims + 1)
            // may be more when random salt in issuer signed item contains "D818"
        }
    }

    "IssuerAuth" {
        val mso = mso()
        val serializedMso = mso.serializeForIssuerAuth()
        val input = withoutTag24(allowed = 1) {
            SignCose<CoseHeaderMdoc, MobileSecurityObject>(EphemeralKeyWithoutCert(), CoseHeaderMdoc)(
                type = null,
                payload = mso,
                serializer = MobileSecurityObject.serializer(),
            ).getOrThrow()
        }

        val serialized = coseCompliantSerializer.encodeToByteArray(input)

        serialized.encodeToString(Base16(true)).shouldContainOnlyOnce("D818")
        serializedMso.encodeToString(Base16(true)).shouldStartWith("D818")
        coseCompliantSerializer.decodeFromByteArray<CoseSign1<CoseHeaderMdoc, MobileSecurityObject>>(serialized)
            .shouldBe(input)
        MobileSecurityObject.deserializeFromIssuerAuth(serializedMso).getOrThrow() shouldBe mso
    }

    "IssuerAuth with the MSO in a byte string without tag 24 does not decode" {
        // MobileSecurityObjectBytes without the tag, which Signum 3.26 still accepted
        val untaggedMso = coseCompliantSerializer.encodeToByteArray(
            ByteStringWrapperSerializer(MobileSecurityObject.serializer()), ByteStringWrapper(mso())
        )
        val issuerAuth = SignCose<CoseHeaderMdoc, ByteArray>(EphemeralKeyWithoutCert(), CoseHeaderMdoc)(
            type = null,
            payload = untaggedMso,
            serializer = ByteArraySerializer(),
        ).getOrThrow().encodeToByteArray()

        val result = catchingUnwrapped {
            coseCompliantSerializer.decodeFromByteArray(IssuerAuthSerializer, issuerAuth)
        }

        result.exceptionOrNull().shouldBeInstanceOf<SerializationException>()
    }
}

/**
 * Creates COSE messages with [create] until one does not contain `D818` more than [allowed] times, as a random
 * signature may contain these bytes by accident.
 */
private suspend inline fun <P> withoutTag24(
    allowed: Int = 0,
    create: () -> CoseSign1<CoseHeaderMdoc, P>,
): CoseSign1<CoseHeaderMdoc, P> {
    while (true) {
        val created = create()
        if ("D818".toRegex().findAll(created.encodeToByteArray().encodeToString(Base16(true))).count() <= allowed)
            return created
    }
}

/**
 * This message as it is received, i.e. decoded from its encoding: a created message with a detached payload still
 * holds its payload, while a received one does not, so the two are not equal.
 */
private inline fun <reified P> CoseSign1<CoseHeaderMdoc, P>.received(): CoseSign1<CoseHeaderMdoc, P> =
    CoseSign1<CoseHeaderMdoc, P>(encodeToByteArray())

/**
 * Ensures serialization of this structure in [IssuerSigned.issuerAuth]:
 * ```
 * IssuerAuth = COSE_Sign1     ; The payload is MobileSecurityObjectBytes
 * MobileSecurityObjectBytes = #6.24(bstr .cbor MobileSecurityObject)
 * ```
 *
 * See ISO/IEC 18013-5:2021, 9.1.2.4 Signing method and structure for MSO
 */
fun MobileSecurityObject.serializeForIssuerAuth() = CborRaw.deserialize(
    coseCompliantSerializer.encodeToByteArray(
        ByteStringWrapperSerializer(MobileSecurityObject.serializer()), ByteStringWrapper(this)
    )
).tagged(24u).encoded

/**
 * Deserializes the structure from the [IssuerSigned.issuerAuth] is deserialized:
 * ```
 * IssuerAuth = COSE_Sign1     ; The payload is MobileSecurityObjectBytes
 * MobileSecurityObjectBytes = #6.24(bstr .cbor MobileSecurityObject)
 * ```
 *
 * See ISO/IEC 18013-5:2021, 9.1.2.4 Signing method and structure for MSO
 */
private fun MobileSecurityObject.Companion.deserializeFromIssuerAuth(it: ByteArray) = catching {
    coseCompliantSerializer.decodeFromByteArray(
        ByteStringWrapperSerializer(serializer()),
        CborRaw.deserialize(it).untagged.encoded
    ).value
}

private fun deviceKeyInfo() =
    DeviceKeyInfo(CoseKey(CoseKeyType.EC2, keyParams = CoseKeyParams.EcYBoolParams(CoseEllipticCurve.P256)))

private fun mso() = MobileSecurityObject(
    parsedVersion = Version(1, 0),
    digest = Digest.SHA256,
    valueDigests = mapOf("foo" to ValueDigestList(listOf(ValueDigest(0U, byteArrayOf())))),
    deviceKeyInfo = deviceKeyInfo(),
    docType = "docType",
    validityInfo = ValidityInfo(Clock.System.now(), Clock.System.now(), Clock.System.now())
)

/** An `IssuerAuth` with a detached MSO, i.e. without an MSO wrapped in tag 24. */
private suspend fun issuerAuth() = withoutTag24 {
    SignCoseDetached<CoseHeaderMdoc, MobileSecurityObject>(EphemeralKeyWithoutCert(), CoseHeaderMdoc)(
        type = null,
        payload = mso(),
        serializer = MobileSecurityObject.serializer(),
    ).getOrThrow()
}.received()

private fun issuerSignedItem() = generateSequence {
    IssuerSignedItem(0u, Random.nextBytes(16), "identifier", ElementValue.text("value"))
}.first { item ->
    // Exclude accidental tag bytes in the unwrapped data before testing the added tag.
    val serialized = coseCompliantSerializer.encodeToByteArray(
        IssuerSignedItemSerializer("org.iso.something", item.elementIdentifier), item
    )
    !serialized.encodeToString(Base16(true)).contains("D818")
}
