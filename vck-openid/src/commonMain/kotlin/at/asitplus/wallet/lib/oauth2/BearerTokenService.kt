package at.asitplus.wallet.lib.oauth2

import at.asitplus.openid.OpenIdConstants
import at.asitplus.wallet.lib.oidvci.OAuth2Exception
import io.github.aakira.napier.Napier

/**
 * Combines simple bearer tokens from [BearerTokenGenerationService] and [BearerTokenVerificationService].
 */
class BearerTokenService(
    override val generation: BearerTokenGenerationService,
    override val verification: BearerTokenVerificationService,
    override val dpopSigningAlgValuesSupportedStrings: Set<String>?,
    override val supportsRefreshTokens: Boolean,
) : TokenService {

    suspend fun readUserInfo(
        authorizationHeader: String,
        request: RequestInfo?,
    ): ValidatedAccessToken =
        if (authorizationHeader.startsWith(OpenIdConstants.TOKEN_TYPE_BEARER, ignoreCase = true)) {
            val token = authorizationHeader.removePrefix(OpenIdConstants.TOKEN_PREFIX_BEARER).split(" ").last()
            generation.verifyAccessToken(token)
                ?: throw OAuth2Exception.InvalidToken("access token not valid")
                    .also { Napier.v { "readUserInfo: access token not valid: $token" } }
        } else {
            Napier.v { "readUserInfo: no Bearer access token in authorization header $authorizationHeader" }
            throw OAuth2Exception.InvalidToken("authorization header not valid: no Bearer access token")
        }

}