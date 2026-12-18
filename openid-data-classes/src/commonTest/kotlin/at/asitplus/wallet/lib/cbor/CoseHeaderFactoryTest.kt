package at.asitplus.wallet.lib.cbor

import at.asitplus.iso.CoseHeaderMdoc
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseContentType
import at.asitplus.signum.indispensable.cosef.CoseHeader
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import kotlin.random.Random

/**
 * The COSE headers by standard: what their factories put into which parameter, and the labels they write.
 */
val CoseHeaderFactoryTest by matrixSuite {

    val algorithm = CoseAlgorithm.Signature.ES256
    val keyId = "key-1".encodeToByteArray()
    val certificateChain = listOf(Random.nextBytes(32), Random.nextBytes(32))
    val statusListType = CoseContentType.MediaType("application/statuslist+cwt")
    val wrprcType = CoseContentType.MediaType("rc-wrp+cwt")

    val factories: Map<String, CoseHeaderFactory<*>> = mapOf(
        "CoseHeaderMdoc" to CoseHeaderMdoc,
        "CoseHeaderStatusList" to CoseHeaderStatusList,
        "CoseHeaderWrprc" to CoseHeaderWrprc,
    )

    factories.forEach { (name, factory) ->
        "$name references a key by its certificate chain in x5chain" {
            val key = CoseKeyReference(certificateChain = certificateChain)

            val header: CoseHeader = factory.create(algorithm, null, key)

            header.apply {
                this.algorithm shouldBe algorithm
                this.certificateChain.shouldBeContentOf(certificateChain)
                this.keyId.shouldBeNull()
            }
        }

        "$name references no key" {
            val header: CoseHeader = factory.create(algorithm, null, CoseKeyReference.None)

            header.apply {
                this.keyId.shouldBeNull()
                this.certificateChain.shouldBeNull()
            }
        }
    }

    factories.filterKeys { it != "CoseHeaderWrprc" }.forEach { (name, factory) ->
        "$name references a key by its key ID in kid and its certificate chain in x5chain" {
            val key = CoseKeyReference(keyId = keyId, certificateChain = certificateChain)

            val header: CoseHeader = factory.create(algorithm, null, key)

            header.apply {
                this.keyId shouldBe keyId
                this.certificateChain.shouldBeContentOf(certificateChain)
            }
        }
    }

    "CoseHeaderWrprc refuses a key ID" {
        val key = CoseKeyReference(keyId = keyId)

        shouldThrow<IllegalArgumentException> { CoseHeaderWrprc.create(algorithm, wrprcType, key) }
    }

    factories.filterKeys { it != "CoseHeaderMdoc" }.forEach { (name, factory) ->
        "$name carries the type in typ" {
            val header: CoseHeader = factory.create(algorithm, statusListType, CoseKeyReference.None)

            header.type shouldBe statusListType
        }
    }

    "CoseHeaderMdoc refuses a type" {
        shouldThrow<IllegalArgumentException> {
            CoseHeaderMdoc.create(algorithm, statusListType, CoseKeyReference.None)
        }
    }

    "CoseHeaderMdoc writes alg, kid and x5chain under labels 1, 4 and 33" {
        val header = CoseHeaderMdoc(algorithm = algorithm, keyId = keyId, certificateChain = certificateChain)

        val encoded = coseCompliantSerializer.encodeToByteArray(CoseHeaderMdoc.headerSerializer, header)

        encoded.labels() shouldBe setOf(1L, 4L, 33L)
        coseCompliantSerializer.decodeFromByteArray(CoseHeaderMdoc.headerSerializer, encoded) shouldBe header
    }

    "CoseHeaderStatusList writes alg, kid, typ and x5chain under labels 1, 4, 16 and 33" {
        val header = CoseHeaderStatusList(algorithm, keyId, statusListType, certificateChain)

        val encoded = coseCompliantSerializer.encodeToByteArray(CoseHeaderStatusList.headerSerializer, header)

        encoded.labels() shouldBe setOf(1L, 4L, 16L, 33L)
        coseCompliantSerializer.decodeFromByteArray(CoseHeaderStatusList.headerSerializer, encoded) shouldBe header
    }

    "CoseHeaderWrprc writes alg, typ and x5chain under labels 1, 16 and 33" {
        val header = CoseHeaderWrprc(algorithm, wrprcType, certificateChain)

        val encoded = coseCompliantSerializer.encodeToByteArray(CoseHeaderWrprc.headerSerializer, header)

        encoded.labels() shouldBe setOf(1L, 16L, 33L)
        coseCompliantSerializer.decodeFromByteArray(CoseHeaderWrprc.headerSerializer, encoded) shouldBe header
    }

    "headers compare key IDs and certificate chains by content" {
        val header = CoseHeaderStatusList(algorithm, keyId, statusListType, certificateChain)

        val copy = header.copy(keyId = keyId.copyOf(), certificateChain = certificateChain.map { it.copyOf() })

        copy shouldBe header
        copy.hashCode() shouldBe header.hashCode()
    }

    "key references compare key IDs and certificate chains by content" {
        val reference = CoseKeyReference(keyId, certificateChain)

        val copy = CoseKeyReference(keyId.copyOf(), certificateChain.map { it.copyOf() })

        copy shouldBe reference
        copy.hashCode() shouldBe reference.hashCode()
    }
}

/** The labels of the CBOR map these bytes encode. */
private fun ByteArray.labels(): Set<Long> =
    CborRaw.deserialize(this).entries().mapTo(mutableSetOf()) { it.first.long() }

private fun List<ByteArray>?.shouldBeContentOf(expected: List<ByteArray>) =
    this?.map { it.toList() } shouldBe expected.map { it.toList() }
