import Foundation
import VckIos

public extension TokenResponseParameters {
    /// Matches Kotlin's defaults, with required arguments first. `expires` and `interval` are in seconds, unlike the
    /// raw `Duration` bits of Kotlin's primary initializer. The wire format carries whole seconds (`expires_in` in
    /// RFC 6749, 5.1, and `interval` in OpenID4VCI), so fractions are dropped.
    convenience init(
        accessToken: String,
        tokenType: String,
        refreshToken: String? = nil,
        expires: TimeInterval? = nil,
        scope: String? = nil,
        authorizationPending: KotlinBoolean? = nil,
        interval: TimeInterval? = nil,
        authorizationDetails: Set<AuthorizationDetails>? = nil,
        credentialId: String? = nil
    ) {
        self.init(
            accessToken: accessToken, refreshToken: refreshToken, tokenType: tokenType,
            expires: expires.map { DurationBridge.shared.boxedSeconds(seconds: $0) }, scope: scope,
            authorizationPending: authorizationPending,
            interval: interval.map { DurationBridge.shared.boxedSeconds(seconds: $0) },
            authorizationDetails: authorizationDetails, credentialId: credentialId
        )
    }
}
