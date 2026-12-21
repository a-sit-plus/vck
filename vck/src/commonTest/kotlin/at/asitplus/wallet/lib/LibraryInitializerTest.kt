package at.asitplus.wallet.lib

import at.asitplus.iso.ElementValue
import at.asitplus.iso.IssuerSignedItem
import at.asitplus.iso.IssuerSignedList
import at.asitplus.iso.IssuerSignedListSerializer
import at.asitplus.iso.decodeElementValue
import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.data.AttributeIndex
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.PLAIN_JWT
import at.asitplus.wallet.lib.data.CredentialRepresentation
import at.asitplus.wallet.lib.data.CredentialScheme
import com.benasher44.uuid.uuid4
import io.kotest.matchers.shouldBe
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.JsonPrimitive
import kotlin.random.Random

private data class TestCredentialScheme(
    override val vcType: String? = null,
    override val sdJwtType: String? = null,
    override val isoNamespace: String? = null,
    override val isoDocType: String? = null,
    override val supportedRepresentations: Collection<CredentialRepresentation> = listOf(PLAIN_JWT),
) : CredentialScheme

val LibraryInitializerTest by matrixSuite {
    "registerExtensionLibrary registers schemes without serializer modules" {
        val scheme = TestCredentialScheme(
            vcType = "TestCredential-${uuid4()}",
        )

        LibraryInitializer.registerExtensionLibrary(scheme)

        AttributeIndex.resolveAttributeType(scheme.vcType!!) shouldBe scheme
    }

    "registerCredentialSerializers has no effect: element values stay as encoded" {
        @Serializable
        data class MockIssuerSignedValue(val value: String)

        val elementId = "element-${uuid4()}"
        val isoNamespace = "namespace.${uuid4()}"
        @Suppress("DEPRECATION")
        LibraryInitializer.registerCredentialSerializers(
            jsonValueEncoder = { value: Any -> JsonPrimitive(value.toString()) },
            itemValueSerializerMap = mapOf(isoNamespace to mapOf(elementId to String.serializer())),
        )
        val elementValue = ElementValue.of(MockIssuerSignedValue("round-trip"), MockIssuerSignedValue.serializer())
        val list = IssuerSignedList(
            listOf(ByteStringWrapper(IssuerSignedItem(1u, Random.nextBytes(16), elementId, elementValue)))
        )

        val decodedList = coseCompliantSerializer.decodeFromByteArray(
            IssuerSignedListSerializer(isoNamespace),
            coseCompliantSerializer.encodeToByteArray(IssuerSignedListSerializer(isoNamespace), list),
        )

        decodedList shouldBe list
        decodedList.entries.single().value.decodeElementValue(MockIssuerSignedValue.serializer()) shouldBe
                MockIssuerSignedValue("round-trip")
    }
}
