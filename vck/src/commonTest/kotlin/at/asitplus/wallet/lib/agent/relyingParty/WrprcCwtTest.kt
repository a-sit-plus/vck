package at.asitplus.wallet.lib.agent.relyingParty

import at.asitplus.etsi.relyingParty.WrpClaim
import at.asitplus.etsi.relyingParty.WrpClaimPathSegment
import at.asitplus.etsi.relyingParty.WrpPayload
import at.asitplus.iso.CoseHeaderLegacy
import at.asitplus.iso.DocRequestInfo
import at.asitplus.signum.indispensable.cosef.CoseContentType
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.cbor.SignCose
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray

val WrprcCwtTest by matrixSuite {

    "claim paths of a CWT WRPRC are encoded as CBOR text strings and null" {
        val claim = WrpClaim(listOf(WrpClaimPathSegment.Name(DEFAULT_DOCTYPE), WrpClaimPathSegment.AllElements))

        val encoded = coseCompliantSerializer.encodeToByteArray(WrpClaim.serializer(), claim)

        coseCompliantSerializer.decodeFromByteArray(WrpClaim.serializer(), encoded) shouldBe claim
    }

    "eUWrprc round-trips as a CBOR byte string" {
        val payload = buildWrpPayload(wrpIdentifier = "WRP-wireformat-test")
        val payloadBytes = coseCompliantSerializer.encodeToByteArray(WrpPayload.serializer(), payload)
        val cose = SignCose<ByteArray>(EphemeralKeyWithoutCert())(
            header = CoseHeaderLegacy(type = CoseContentType.MediaType("rc-wrp+cwt")),
            unprotectedLabels = setOf(),
            payload = payloadBytes,
            serializer = ByteArraySerializer(),
        ).getOrThrow()
        val coseBytes = coseCompliantSerializer.encodeToByteArray(cose)

        val docRequestInfo = DocRequestInfo(euWrprc = coseBytes)

        val serialized = coseCompliantSerializer.encodeToByteArray(docRequestInfo)
        val decoded = coseCompliantSerializer.decodeFromByteArray<DocRequestInfo>(serialized)
        decoded shouldBe docRequestInfo

        decoded.euWrprc.shouldNotBeNull() shouldBe coseBytes

        val decodedCose = coseCompliantSerializer.decodeFromByteArray<CoseSign1<CoseHeaderLegacy, ByteArray>>(decoded.euWrprc!!)
        decodedCose shouldBe cose
        decodedCose.payload shouldBe payloadBytes
    }
}
