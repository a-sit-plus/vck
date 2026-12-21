package at.asitplus.wallet.lib.agent

import at.asitplus.iso.FullDateSerializer
import at.asitplus.iso.MobileSecurityObject
import at.asitplus.iso.decodeElementValue
import at.asitplus.signum.indispensable.cosef.coseKey
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.josef.typed
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.cbor.VerifyCoseSignatureWithKey
import at.asitplus.wallet.lib.data.ConstantIndex
import at.asitplus.wallet.lib.data.VerifiableCredentialJws
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import at.asitplus.wallet.lib.jws.JwsHeaderSdJwtVc
import at.asitplus.wallet.lib.jws.VerifyJwsSignature
import com.goncalossilva.resources.Resource
import io.kotest.matchers.maps.shouldNotBeEmpty
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import kotlinx.datetime.LocalDate
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement

/**
 * Stored entries as VC-K 10.0.0 wrote them before Signum 4, i.e. built against Signum 3.26.0 at commit `508a89e76`,
 * from `src/commonTest/resources/storeentry-legacy`: each one is decoded, usable, and encoded to the same JSON again.
 * Validity periods of the credentials are not checked, as they expire.
 * - `vc.json`, `sd-jwt.json`, `iso.json`: issued by `DummyCredentialDataProvider` to a holder, as in
 *   [StoreEntrySerializationTest].
 * - `iso-oid4vci.json`: the ISO mDoc from an OID4VCI credential response of [StoreEntrySerializationTest].
 */
val StoreEntryLegacyFixturesTest by matrixSuite {

    fun fixture(name: String) = Resource("storeentry-legacy/$name").readText()

    "VC is decoded, its JWS verifies with its issuer certificate, and it is encoded to the same JSON" {
        val stored = fixture("vc.json")

        val entry = joseCompliantSerializer.decodeFromString<SubjectCredentialStore.StoreEntry.Vc>(stored)

        val jws = JwsCompact<JwsHeaderRfc7515, VerifiableCredentialJws>(entry.vcSerialized)
        jws.payload shouldBe entry.vc
        VerifyJwsSignature()(jws, entry.issuer.shouldNotBeNull().publicKey).isSuccess shouldBe true
        Json.parseToJsonElement(joseCompliantSerializer.encodeToString(entry)) shouldBe Json.parseToJsonElement(stored)
    }

    "SD-JWT is decoded with its disclosures, its JWS verifies with its issuer certificate, and it is encoded to the same JSON" {
        val stored = fixture("sd-jwt.json")

        val entry = joseCompliantSerializer.decodeFromString<SubjectCredentialStore.StoreEntry.SdJwt>(stored)

        val decoded = entry.decoded()
        entry.disclosures.shouldNotBeEmpty()
        decoded.validDisclosures.keys shouldBe entry.disclosures.keys
        val jws = decoded.sdJwtSigned.jws.typed<JwsHeaderSdJwtVc, JsonElement>()
        VerifyJwsSignature()(jws, entry.issuer.shouldNotBeNull().publicKey).isSuccess shouldBe true
        Json.parseToJsonElement(joseCompliantSerializer.encodeToString(entry)) shouldBe Json.parseToJsonElement(stored)
    }

    listOf("iso.json", "iso-oid4vci.json").forEach { name ->
        "ISO mDoc $name is decoded, its issuerAuth verifies with its issuer certificate, and it is encoded to the same JSON" {
            val stored = fixture(name)

            val entry = joseCompliantSerializer.decodeFromString<SubjectCredentialStore.StoreEntry.Iso>(stored)

            val issuerAuth = entry.issuerSigned.issuerAuth
            issuerAuth.payload.shouldNotBeNull().docType shouldBe entry.schemeIdentifier
            VerifyCoseSignatureWithKey<MobileSecurityObject>()(
                issuerAuth, entry.issuer.shouldNotBeNull().publicKey.coseKey, byteArrayOf(), null
            ).isSuccess shouldBe true
            Json.parseToJsonElement(joseCompliantSerializer.encodeToString(entry)) shouldBe Json.parseToJsonElement(stored)
        }
    }

    "ISO mDoc iso.json keeps its data element values as issued, without any registered serializer" {
        val stored = fixture("iso.json")

        val entry = joseCompliantSerializer.decodeFromString<SubjectCredentialStore.StoreEntry.Iso>(stored)

        val items = entry.issuerSigned.namespaces.shouldNotBeNull()
            .getValue(ConstantIndex.AtomicAttribute2023.isoNamespace).entries.associate {
                it.value.elementIdentifier to it.value
            }
        items.getValue(ConstantIndex.AtomicAttribute2023.CLAIM_GIVEN_NAME).elementValue.text() shouldBe "Susanne"
        items.getValue(ConstantIndex.AtomicAttribute2023.CLAIM_FAMILY_NAME).elementValue.text() shouldBe "Meier"
        items.getValue(ConstantIndex.AtomicAttribute2023.CLAIM_DATE_OF_BIRTH)
            .decodeElementValue(FullDateSerializer) shouldBe LocalDate(1990, 1, 1)
        items.getValue(ConstantIndex.AtomicAttribute2023.CLAIM_PORTRAIT).elementValue.bytes().size shouldBe 32
    }
}
