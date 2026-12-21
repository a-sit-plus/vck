package examples.docs

import at.asitplus.wallet.lib.LibraryInitializer
import at.asitplus.wallet.lib.data.AttributeIndex
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.ISO_MDOC
import at.asitplus.wallet.lib.data.CredentialMetadataLookup
import at.asitplus.wallet.lib.ktor.openid.RemoteCredentialMetadataRegistry
import at.asitplus.wallet.sdjwt.SdJwtVcType
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.shouldBe
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.http.HttpStatusCode
import kotlin.time.Clock

/** Registers the registry of the manual, which fetches documents with [httpClient]. */
fun registerRemoteCredentialMetadata(httpClient: HttpClient) {
    // --8<-- [start:schemes-remote-registry]
    val base = "https://raw.githubusercontent.com/a-sit-plus/credentials-collection/main"

    LibraryInitializer.registerCredentialMetadataRegistry(
        RemoteCredentialMetadataRegistry(
            httpClient = httpClient,
            clock = Clock.System,
        /* (1)! */documentUrls = mutableMapOf(
                SdJwtVcType("urn:eudi:ehic:1") to "$base/ehic.json",
                SdJwtVcType("eu.europa.ec.av.1") to "$base/age-verification.json",
            ),
        /* (2)! */aliases = mapOf(
                CredentialMetadataLookup(ISO_MDOC, "eu.europa.ec.av.1") to SdJwtVcType("eu.europa.ec.av.1"),
            ),
        )
    )
    // --8<-- [end:schemes-remote-registry]
}

val RemoteCredentialMetadataExamples by testSuite {

    test("an ISO mdoc doctype resolves through its alias to the fetched document of its vct") {
        val requested = mutableListOf<String>()
        val httpClient = HttpClient(MockEngine { request ->
            requested.add(request.url.toString())
            respond(content = """{"vct": "eu.europa.ec.av.1"}""", status = HttpStatusCode.OK)
        })
        registerRemoteCredentialMetadata(httpClient)

        val scheme = AttributeIndex.resolveIdentifier("eu.europa.ec.av.1", ISO_MDOC)

        scheme.sdJwtType shouldBe "eu.europa.ec.av.1"
        requested shouldContain
                "https://raw.githubusercontent.com/a-sit-plus/credentials-collection/main/age-verification.json"
    }
}
