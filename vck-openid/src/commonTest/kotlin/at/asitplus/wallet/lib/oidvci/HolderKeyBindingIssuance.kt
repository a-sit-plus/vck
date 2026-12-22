package at.asitplus.wallet.lib.oidvci

import at.asitplus.catching
import at.asitplus.iso.IssuerSignedItem
import at.asitplus.openid.SupportedCredentialFormat
import at.asitplus.openid.TokenResponseParameters
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.wallet.lib.agent.ClaimToBeIssued
import at.asitplus.wallet.lib.agent.CredentialToBeIssued
import at.asitplus.wallet.lib.agent.EphemeralKeyWithSelfSignedCert
import at.asitplus.wallet.lib.agent.IssuerAgent
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.ISO_MDOC
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.PLAIN_JWT
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.SD_JWT
import at.asitplus.wallet.lib.data.CredentialRepresentation
import at.asitplus.wallet.lib.data.CredentialScheme
import at.asitplus.wallet.lib.data.IsoMdocCredentialScheme
import at.asitplus.wallet.lib.data.SdJwtCredentialScheme
import at.asitplus.wallet.lib.data.VcJwtCredentialScheme
import at.asitplus.wallet.lib.data.rfc3986.toUri
import at.asitplus.wallet.lib.oauth2.OAuth2Client
import at.asitplus.wallet.lib.oauth2.SimpleAuthorizationService
import at.asitplus.wallet.lib.openid.AuthenticationResponseResult
import at.asitplus.wallet.lib.openid.DummyUserProvider
import at.asitplus.wallet.sdjwt.HolderKeyBinding
import com.benasher44.uuid.uuid4
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes

/** A scheme for tests, offered as an mdoc, an SD-JWT VC and a W3C VC, with one claim. */
internal class HolderKeyBindingScheme(
    override val holderKeyBinding: HolderKeyBinding,
) : IsoMdocCredentialScheme, SdJwtCredentialScheme, VcJwtCredentialScheme {
    private val type = "urn:test:holder-key-binding"
    override val isoDocType = type
    override val isoNamespace = type
    override val sdJwtType = type
    override val vcType = "HolderKeyBinding"
    override val supportedRepresentations: Collection<CredentialRepresentation> = listOf(ISO_MDOC, SD_JWT, PLAIN_JWT)

    companion object {
        const val CLAIM = "given_name"
        const val VALUE = "Susanne"
    }
}

/** Resolves only [scheme], which is not registered globally, so that other tests do not see it. */
private class SingleSchemeMapper(
    private val scheme: HolderKeyBindingScheme,
    private val delegate: CredentialSchemeMapper = DefaultCredentialSchemeMapper(),
) : CredentialSchemeMapper by delegate {
    override fun decodeFromCredentialIdentifier(input: String): Pair<CredentialScheme, CredentialRepresentation>? =
        delegate.map(scheme)[input]?.let { scheme to it.format.toRepresentation() }
}

/** An issuer of credentials of [scheme] over OpenID4VCI, for the authorization code flow. */
internal class HolderKeyBindingIssuance(val scheme: HolderKeyBindingScheme) {
    private val mapper = SingleSchemeMapper(scheme)
    private val oauth2Client = OAuth2Client()
    private val authorizationService = SimpleAuthorizationService(
        requirePushedAuthorizationRequests = false,
        strategy = CredentialAuthorizationServiceStrategy(setOf(scheme), mapper),
    )
    val server = OpenId4VciServer(
        authorizationService = authorizationService,
        issuer = IssuerAgent(
            keyMaterial = EphemeralKeyWithSelfSignedCert.createBlocking(),
            identifier = "https://issuer.example.com/".toUri(),
        ),
        credentialSchemes = setOf(scheme),
        credentialSchemeMapper = mapper,
    )

    fun format(representation: CredentialRepresentation): SupportedCredentialFormat =
        server.metadata.supportedCredentialConfigurations.getValue(mapper.toCredentialIdentifier(scheme, representation))

    suspend fun token(format: SupportedCredentialFormat): TokenResponseParameters {
        val state = uuid4().toString()
        val request = oauth2Client.createAuthRequestJar(
            state = state,
            scope = format.scope,
            resource = server.metadata.credentialIssuer,
        )
        val response = authorizationService.authorize(request) { catching { DummyUserProvider.user } }
            .getOrThrow().shouldBeInstanceOf<AuthenticationResponseResult.Redirect>()
        return authorizationService.token(
            oauth2Client.createTokenRequestParameters(
                state = state,
                authorization = OAuth2Client.AuthorizationForToken.Code(response.params?.code.shouldNotBeNull()),
                scope = format.scope,
                resource = server.metadata.credentialIssuer,
            ), null
        ).getOrThrow()
    }

    suspend fun nonce(): String = server.nonceWithDpopNonce().getOrThrow().response.clientNonce
}

/** Issues credentials bound to the key [selectKey] returns for the key that has been requested. */
internal fun holderKeyBindingProvider(
    selectKey: (PublicKey?) -> PublicKey? = { it },
) = CredentialDataProviderFun { input ->
    catching {
        val expiration = Clock.System.now() + 1.minutes
        when (input.credentialRepresentation) {
            ISO_MDOC -> CredentialToBeIssued.Iso(
                issuerSignedItems = listOf(
                    IssuerSignedItem(
                        0U, Random.nextBytes(16), HolderKeyBindingScheme.CLAIM, HolderKeyBindingScheme.VALUE
                    )
                ),
                expiration = expiration,
                scheme = input.credentialScheme as IsoMdocCredentialScheme,
                subjectPublicKey = selectKey(input.subjectPublicKey),
                userInfo = input.userInfo,
            )

            SD_JWT -> CredentialToBeIssued.VcSd(
                claims = listOf(ClaimToBeIssued(HolderKeyBindingScheme.CLAIM, HolderKeyBindingScheme.VALUE)),
                expiration = expiration,
                scheme = input.credentialScheme as SdJwtCredentialScheme,
                subjectPublicKey = selectKey(input.subjectPublicKey),
                userInfo = input.userInfo,
            )

            PLAIN_JWT -> selectKey(input.subjectPublicKey).let { key ->
                CredentialToBeIssued.VcJwt(
                    subject = buildJsonObject {
                        key?.let { put("id", it.didEncoded) }
                        put(HolderKeyBindingScheme.CLAIM, HolderKeyBindingScheme.VALUE)
                    },
                    expiration = expiration,
                    scheme = input.credentialScheme as VcJwtCredentialScheme,
                    subjectPublicKey = key,
                    userInfo = input.userInfo,
                )
            }
        }
    }
}
