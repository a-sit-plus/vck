package at.asitplus.wallet.lib.data

import at.asitplus.signum.indispensable.cosef.CoseContentType
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.EphemeralKeyWithSelfSignedCert
import at.asitplus.wallet.lib.agent.StatusListAgent
import at.asitplus.wallet.lib.cbor.CoseHeaderStatusList
import at.asitplus.wallet.lib.cbor.VerifyCoseSignature
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.MediaTypes
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.StatusListTokenPayload
import io.kotest.matchers.shouldBe
import kotlinx.serialization.decodeFromByteArray
import kotlin.time.Clock

val StatusListCwtPublicationTest by matrixSuite {
    "published status list CWT has COSE Sign1 tag 18" {
        val cwt = StatusListCwt(
            StatusListAgent(keyMaterial = EphemeralKeyWithSelfSignedCert()).issueStatusListCwt(),
            Clock.System.now()
        )

        val bytes = cwt.encodeForPublication()

        bytes[0].toInt() and 0xff shouldBe 0xd2
        bytes[1].toInt() and 0xff shouldBe 0x84
        CborRaw.deserialize(bytes).tags shouldBe listOf(CoseSign1.CBOR_TAG)
        val parsed = CoseSign1<CoseHeaderStatusList, ByteArray>(bytes)
        parsed.header.type shouldBe CoseContentType.MediaType(MediaTypes.Application.STATUSLIST_CWT)
        VerifyCoseSignature<ByteArray>()(parsed, byteArrayOf(), null).isSuccess shouldBe true
        coseCompliantSerializer.decodeFromByteArray<StatusListTokenPayload>(parsed.payload!!)
            .subject shouldBe cwt.parsedPayload.getOrThrow().subject
    }

    "a status list CWT received with tag 18 is published with tag 18, once" {
        val created = StatusListAgent(keyMaterial = EphemeralKeyWithSelfSignedCert()).issueStatusListCwt()
        val received = CborRaw.deserialize(created.encodeToByteArray()).tagged(CoseSign1.CBOR_TAG).encoded
        val cwt = StatusListCwt(CoseSign1<CoseHeaderStatusList, ByteArray>(received), Clock.System.now())

        val bytes = cwt.encodeForPublication()

        bytes shouldBe received
        CborRaw.deserialize(bytes).tags shouldBe listOf(CoseSign1.CBOR_TAG)
    }

    "a status list CWT received without a tag is published with tag 18" {
        val received = StatusListAgent(keyMaterial = EphemeralKeyWithSelfSignedCert()).issueStatusListCwt()
            .encodeToByteArray()
        val cwt = StatusListCwt(CoseSign1<CoseHeaderStatusList, ByteArray>(received), Clock.System.now())

        val bytes = cwt.encodeForPublication()

        bytes shouldBe CborRaw.deserialize(received).tagged(CoseSign1.CBOR_TAG).encoded
        CborRaw.deserialize(bytes).tags shouldBe listOf(CoseSign1.CBOR_TAG)
    }
}
