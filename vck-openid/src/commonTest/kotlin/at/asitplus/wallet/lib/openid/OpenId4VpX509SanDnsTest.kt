package at.asitplus.wallet.lib.openid

import at.asitplus.openid.AuthenticationRequestParameters
import at.asitplus.openid.OpenIdConstants
import at.asitplus.openid.RequestParametersFrom
import at.asitplus.openid.formUrlEncode
import at.asitplus.signum.indispensable.asn1.Asn1EncapsulatingOctetString
import at.asitplus.signum.indispensable.asn1.Asn1Primitive
import at.asitplus.signum.indispensable.asn1.Asn1String
import at.asitplus.signum.indispensable.asn1.KnownOIDs
import at.asitplus.signum.indispensable.asn1.encoding.Asn1
import at.asitplus.signum.indispensable.asn1.subjectAltName_2_5_29_17
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.pki.SubjectAltNameImplicitTags
import at.asitplus.signum.indispensable.pki.X509CertificateExtension
import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.RequestedCredential
import at.asitplus.wallet.lib.agent.EphemeralKeyWithSelfSignedCert
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.HolderKeyResolver
import at.asitplus.wallet.lib.agent.RandomSource
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_GIVEN_NAME
import at.asitplus.wallet.lib.data.JsonClaimReference
import at.asitplus.wallet.lib.openid.DummyCredentialDataProvider.issueAndStoreSdJwt
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.runBlocking

val OpenId4VpX509SanDnsTest by matrixSuite {

    fixture {
        runBlocking {
            val holderKeyMaterial = EphemeralKeyWithoutCert()
            val holderAgent = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKeyMaterial)).also {
                issueAndStoreSdJwt(it, holderKeyMaterial)
            }
            val clientId = "example.com"
            val extensions = listOf(
                X509CertificateExtension(
                    KnownOIDs.subjectAltName_2_5_29_17,
                    critical = false,
                    Asn1EncapsulatingOctetString(
                        listOf(
                            Asn1.Sequence {
                                +Asn1Primitive(
                                    SubjectAltNameImplicitTags.dNSName,
                                    Asn1String.UTF8(clientId).encodeToTlv().content
                                )
                            }
                        ))))
            val verifierKeyMaterial = EphemeralKeyWithSelfSignedCert(extensions = extensions)
            val verifierOid4vp = OpenId4VpVerifier(
                keyMaterial = verifierKeyMaterial,
                clientIdScheme = ClientIdScheme.CertificateSanDns(
                    listOf(verifierKeyMaterial.getCertificate()!!),
                    clientId,
                    clientId
                ),
                presentationPolicy = testPresentationPolicy,
            )
            object {
                val verifierOid4vp = verifierOid4vp
                val holderKeyMaterial = holderKeyMaterial
                val holderAgent = holderAgent
                var holderOid4vp = OpenId4VpHolder(
                    holder = holderAgent,
                    randomSource = RandomSource.Default,
                )

            }
        }
    } - {

        "test with request object" {
            val requestUrl = "https://example.com/request"
            val (walletUrl, jar) = it.verifierOid4vp.createAuthnRequest(
                OpenId4VpRequestOptions(
                    presentationRequest = CredentialPresentationRequestBuilder(
                        RequestedCredential.SdJwt(
                            AtomicAttribute2023,
                            JsonClaimReference(CLAIM_GIVEN_NAME),
                        ),
                    ).toDCQLRequest(),
                    responseMode = OpenIdConstants.ResponseMode.DirectPost,
                    responseUrl = "https://example.com/response",
                ),
                CreationOptions.SignedRequestByReference("haip://", requestUrl)
            ).getOrThrow()
            jar.shouldNotBeNull()

            val endpoint = requestUriEndpoint(requestUrl) { parameters -> jar.invoke(parameters).getOrThrow() }

            val authnResponse = it.holderOid4vp.createAuthorizationResponse(walletUrl, endpoint).getOrThrow()
                .shouldBeInstanceOf<AuthenticationResponseResult.Post>()

            it.verifierOid4vp.validateAuthnResponse(authnResponse.params.formUrlEncode()).getOrThrow()
                .singleAcceptedPresentation().sdJwtVc
                .decoded.reconstructedJsonObject[CLAIM_GIVEN_NAME].shouldNotBeNull()

        }

        "request object names the client identifier with its prefix as issuer" {
            val requestUrl = "https://example.com/request"
            val createdRequest = it.verifierOid4vp.createAuthnRequest(
                OpenId4VpRequestOptions(
                    presentationRequest = CredentialPresentationRequestBuilder(
                        RequestedCredential.SdJwt(
                            AtomicAttribute2023,
                            JsonClaimReference(CLAIM_GIVEN_NAME),
                        ),
                    ).toDCQLRequest(),
                    responseMode = OpenIdConstants.ResponseMode.DirectPost,
                    responseUrl = "https://example.com/response",
                ),
                CreationOptions.SignedRequestByReference("haip://", requestUrl)
            ).getOrThrow()
            val loadRequestObject = createdRequest.loadRequestObject.shouldNotBeNull()
            val endpoint = requestUriEndpoint(requestUrl) { parameters -> loadRequestObject(parameters).getOrThrow() }

            val state = it.holderOid4vp.prepareAuthorizationResponse(createdRequest.url, endpoint).getOrThrow()

            state.request.shouldBeInstanceOf<RequestParametersFrom.Jws<AuthenticationRequestParameters>>().apply {
                jws.shouldBeInstanceOf<JwsCompact>().jwsHeader.type shouldBe "oauth-authz-req+jwt"
                parameters.issuer shouldBe "x509_san_dns:example.com"
                parameters.audience shouldBe "https://self-issued.me/v2"
                parameters.clientId shouldBe "x509_san_dns:example.com"
            }
        }

        "test with encryption" {
            val requestUrl = "https://example.com/request"
            val (walletUrl, jar) = it.verifierOid4vp.createAuthnRequest(
                OpenId4VpRequestOptions(
                    presentationRequest = CredentialPresentationRequestBuilder(
                        RequestedCredential.SdJwt(
                            AtomicAttribute2023,
                            JsonClaimReference(CLAIM_GIVEN_NAME),
                        ),
                    ).toDCQLRequest(),
                    responseMode = OpenIdConstants.ResponseMode.DirectPostJwt,
                    responseUrl = "https://example.com/response",
                ),
                CreationOptions.SignedRequestByReference("haip://", requestUrl)
            ).getOrThrow()
            jar.shouldNotBeNull()

            val endpoint = requestUriEndpoint(requestUrl) { parameters -> jar.invoke(parameters).getOrThrow() }

            val authnResponse = it.holderOid4vp.createAuthorizationResponse(walletUrl, endpoint).getOrThrow()
                .shouldBeInstanceOf<AuthenticationResponseResult.Post>()

            it.verifierOid4vp.validateAuthnResponse(authnResponse.params.formUrlEncode()).getOrThrow()
                .singleAcceptedPresentation().sdJwtVc
                .decoded.reconstructedJsonObject[CLAIM_GIVEN_NAME].shouldNotBeNull()
        }
    }
}
