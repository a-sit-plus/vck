package at.asitplus.wallet.lib.openid

import at.asitplus.openid.AuthenticationRequestParameters
import at.asitplus.openid.JarRequestParameters
import at.asitplus.openid.RequestObjectParameters
import at.asitplus.openid.RequestParametersFrom
import at.asitplus.openid.decodeFromQuery
import at.asitplus.signum.indispensable.josef.JweAlgorithm
import at.asitplus.signum.indispensable.josef.JweEncryption
import at.asitplus.signum.indispensable.josef.JweHeader
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.JwsTyped
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.josef.toFlattened
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.RequestedCredential
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.HolderKeyResolver
import at.asitplus.wallet.lib.agent.RandomSource
import at.asitplus.wallet.lib.data.ConstantIndex
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.*
import at.asitplus.wallet.lib.jws.JwsHeaderOpenId4VpRequest
import com.benasher44.uuid.uuid4
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import io.ktor.http.*
import kotlinx.coroutines.runBlocking

val AuthenticationRequestParameterFromSerializerTest by matrixSuite {

    val clientId = "PRE-REGISTERED-CLIENT"
    val redirectUrl = "https://example.com/rp/${uuid4()}"
    val walletUrl = "https://example.com/wallet/${uuid4()}"
    val holderKeyMaterial = runBlocking { EphemeralKeyWithoutCert() }
    val holderOid4vp = OpenId4VpHolder(
        holder = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKeyMaterial)),
        randomSource = RandomSource.Default,
    )
    val verifierOid4vp = OpenId4VpVerifier(
        keyMaterial = runBlocking { EphemeralKeyWithoutCert() },
        clientIdScheme = ClientIdScheme.PreRegistered(clientId, redirectUrl),
    )
    val representations = listOf(PLAIN_JWT, SD_JWT, ISO_MDOC)
    val byReference = CreationOptions.SignedRequestByReference("https://example.com", "https://example.com")

    representations.forEach { representation ->
        val requestedCredential = when (representation) {
            PLAIN_JWT -> RequestedCredential.VcJwt(ConstantIndex.AtomicAttribute2023)
            SD_JWT -> RequestedCredential.SdJwt(ConstantIndex.AtomicAttribute2023)
            ISO_MDOC -> RequestedCredential.Mdoc(ConstantIndex.AtomicAttribute2023)
        }
        val reqOptions = OpenId4VpRequestOptions(
            presentationRequest = CredentialPresentationRequestBuilder(requestedCredential).toDCQLRequest()
        )

        "URL test $representation" {
            val authnRequest =
                verifierOid4vp.createAuthnRequest(reqOptions, CreationOptions.Query(walletUrl)).getOrThrow().url

            val params = holderOid4vp.prepareAuthorizationResponse(authnRequest).getOrThrow().request
                .shouldBeInstanceOf<RequestParametersFrom.Uri<AuthenticationRequestParameters>>()

            val serialized =
                joseCompliantSerializer.encodeToString<RequestParametersFrom<AuthenticationRequestParameters>>(params)
            joseCompliantSerializer.decodeFromString<RequestParametersFrom<AuthenticationRequestParameters>>(serialized)
                .shouldBe(params)
        }

"Json test $representation" {
            val authnRequest = joseCompliantSerializer.encodeToString(
                verifierOid4vp.createAuthnRequest(reqOptions, byReference).getOrThrow()
                    .loadRequestObject.shouldNotBeNull().invoke(RequestObjectParameters()).getOrThrow().run {
                        JwsCompact<JwsHeaderOpenId4VpRequest, AuthenticationRequestParameters>(this).payload
                    }
            )
            val params = holderOid4vp.prepareAuthorizationResponse(authnRequest).getOrThrow().request
                .shouldBeInstanceOf<RequestParametersFrom.Json<AuthenticationRequestParameters>>()

            val serialized =
                joseCompliantSerializer.encodeToString<RequestParametersFrom<AuthenticationRequestParameters>>(params)
            joseCompliantSerializer.decodeFromString<RequestParametersFrom<AuthenticationRequestParameters>>(serialized)
                .shouldBe(params)
        }

        "DcApiUnsigned test $representation" {
            val parameters = verifierOid4vp.createAuthnRequest(reqOptions, byReference).getOrThrow()
                .loadRequestObject.shouldNotBeNull().invoke(RequestObjectParameters()).getOrThrow().run {
                    JwsCompact<JwsHeaderOpenId4VpRequest, AuthenticationRequestParameters>(this).payload
                }
            val authnRequest = RequestParametersFrom.OpenId4VpDcApiUnsigned(
                parameters = parameters,
                jsonString = joseCompliantSerializer.encodeToString(parameters),
                credentialIds = listOf("1"),
                callingPackageName = "com.example.app",
                callingOrigin = "https://example.com"
            )

            val params = holderOid4vp.startAuthorizationResponsePreparation(authnRequest).getOrThrow().request
                .shouldBeInstanceOf<RequestParametersFrom.OpenId4VpDcApiUnsigned>()

            val serialized =
                joseCompliantSerializer.encodeToString<RequestParametersFrom<AuthenticationRequestParameters>>(params)
            joseCompliantSerializer.decodeFromString<RequestParametersFrom<AuthenticationRequestParameters>>(serialized)
                .shouldBe(params)
        }

        "JwsSigned test $representation" {
            val authnRequestUrl = verifierOid4vp.createAuthnRequest(
                reqOptions, CreationOptions.SignedRequestByValue(walletUrl)
            ).getOrThrow().url

            val jarRequest: JarRequestParameters = Url(authnRequestUrl).decodeFromQuery()
            jarRequest.clientId shouldBe clientId
            val serializedRequest = jarRequest.request.shouldNotBeNull()
            val params = holderOid4vp.prepareAuthorizationResponse(serializedRequest).getOrThrow().request
                .shouldBeInstanceOf<RequestParametersFrom.Jws<AuthenticationRequestParameters>>()

            val serialized =
                joseCompliantSerializer.encodeToString<RequestParametersFrom<AuthenticationRequestParameters>>(params)
            joseCompliantSerializer.decodeFromString<RequestParametersFrom<AuthenticationRequestParameters>>(serialized)
                .shouldBe(params)
        }

        "DcApiSigned test $representation" {
            val authnRequestUrl = verifierOid4vp.createAuthnRequest(
                reqOptions, CreationOptions.SignedRequestByValue(walletUrl)
            ).getOrThrow().url

            val jarRequest: JarRequestParameters = Url(authnRequestUrl).decodeFromQuery()
            jarRequest.clientId shouldBe clientId
            val serializedRequest = jarRequest.request.shouldNotBeNull()
            val authnRequest = RequestParametersFrom.OpenId4VpDcApiSigned(
                jwsTyped = JwsTyped(serializedRequest),
                credentialIds = listOf("1"),
                callingPackageName = "com.example.app",
                callingOrigin = "https://example.com"
            )

            val params = holderOid4vp.startAuthorizationResponsePreparation(authnRequest).getOrThrow().request
                .shouldBeInstanceOf<RequestParametersFrom.OpenId4VpDcApiSigned>()

            val serialized =
                joseCompliantSerializer.encodeToString<RequestParametersFrom<AuthenticationRequestParameters>>(params)
            joseCompliantSerializer.decodeFromString<RequestParametersFrom<AuthenticationRequestParameters>>(serialized)
                .shouldBe(params)
        }

        "DcApiMultiSigned test $representation" {
            val authnRequestUrl = verifierOid4vp.createAuthnRequest(
                reqOptions, CreationOptions.SignedRequestByValue(walletUrl)
            ).getOrThrow().url

            val jarRequest: JarRequestParameters = Url(authnRequestUrl).decodeFromQuery()
            jarRequest.clientId shouldBe clientId
            val serializedRequest = jarRequest.request.shouldNotBeNull()
            val compactTyped = JwsTyped<JwsHeaderOpenId4VpRequest, AuthenticationRequestParameters>(serializedRequest)
            val authnRequest = RequestParametersFrom.OpenId4VpDcApiMultiSigned(
                jwsTyped = JwsTyped<JwsHeaderOpenId4VpRequest, AuthenticationRequestParameters>(
                    listOf(compactTyped.raw.toFlattened())
                ),
                credentialIds = listOf("1"),
                callingPackageName = "com.example.app",
                callingOrigin = "https://example.com"
            )

            val params = holderOid4vp.startAuthorizationResponsePreparation(authnRequest).getOrThrow().request
                .shouldBeInstanceOf<RequestParametersFrom.OpenId4VpDcApiMultiSigned>()

            val serialized =
                joseCompliantSerializer.encodeToString<RequestParametersFrom<AuthenticationRequestParameters>>(params)
            joseCompliantSerializer.decodeFromString<RequestParametersFrom<AuthenticationRequestParameters>>(serialized)
                .shouldBe(params)
        }
    }

    // the JWE header a request was decrypted from, see OpenID4VP 1.0, 5.10, has to survive persisting the state
    "decryptedFrom survives a round trip" {
        val authnRequestUrl = verifierOid4vp.createAuthnRequest(
            OpenId4VpRequestOptions(
                presentationRequest = CredentialPresentationRequestBuilder(
                    RequestedCredential.VcJwt(ConstantIndex.AtomicAttribute2023)
                ).toDCQLRequest()
            ),
            CreationOptions.SignedRequestByValue(walletUrl)
        ).getOrThrow().url
        val serializedRequest =
            Url(authnRequestUrl).decodeFromQuery<JarRequestParameters>().request.shouldNotBeNull()

        val params = RequestParametersFrom.Jws<AuthenticationRequestParameters>(
            jws = JwsTyped<JwsHeaderOpenId4VpRequest, AuthenticationRequestParameters>(serializedRequest).raw,
            parameters = JwsTyped<JwsHeaderOpenId4VpRequest, AuthenticationRequestParameters>(serializedRequest)
                .payload,
            decryptedFrom = JweHeader(
                algorithm = JweAlgorithm.ECDH_ES,
                encryption = JweEncryption.A128GCM,
                keyId = "some-key-id",
            ),
        )

        val serialized =
            joseCompliantSerializer.encodeToString<RequestParametersFrom<AuthenticationRequestParameters>>(params)
        serialized shouldContain "decryptedFrom"
        joseCompliantSerializer.decodeFromString<RequestParametersFrom<AuthenticationRequestParameters>>(serialized)
            .shouldBe(params)

        // state persisted before this field existed still parses, and reports "not encrypted"
        joseCompliantSerializer.decodeFromString<RequestParametersFrom<AuthenticationRequestParameters>>(
            joseCompliantSerializer.encodeToString<RequestParametersFrom<AuthenticationRequestParameters>>(
                params.copy(decryptedFrom = null)
            )
        ).decryptedFrom shouldBe null
    }
}
