import Foundation
import VckIos

/// Building blocks that several Kotlin constructors use as defaults, with Kotlin's default values, which Swift can not
/// construct itself. Each access returns a new instance, as each Kotlin default does.
public enum KotlinDefaults {
    private static var shared: KotlinDefaultsBridge { KotlinDefaultsBridge.shared }

    /// A new in-memory store with Kotlin's default lifetime of entries, e.g. for `walletNonceMapStore` of
    /// `OpenId4VpHolder` or `stateToCodeStore` of `OAuth2Client`.
    public static var mapStore: MapStore { shared.mapStore }

    /// A new in-memory store whose entries expire after `lifetime`. Throws unless `lifetime` is positive.
    public static func mapStore(lifetime: TimeInterval) throws -> MapStore {
        try shared.mapStore(lifetimeSeconds: lifetime)
    }

    /// A new ephemeral P-256 key without certificate, e.g. for DPoP or a `JwtProofCreator`.
    public static var ephemeralKey: KeyMaterial { shared.ephemeralKey }

    /// A new ephemeral P-256 key with a self-signed certificate, e.g. to sign pushed authorization requests.
    public static var ephemeralKeyWithSelfSignedCert: KeyMaterial { shared.ephemeralKeyWithSelfSignedCert }
}
