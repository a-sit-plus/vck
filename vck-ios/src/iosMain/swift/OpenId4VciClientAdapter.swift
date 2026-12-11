import Foundation

public enum OpenId4VciClientDefaults {
    private static var shared: OpenId4VciClientDefaultsBridge { OpenId4VciClientDefaultsBridge.shared }
    public static var keyMaterial: KeyMaterial { shared.keyMaterial }
    public static var encryptionService: WalletEncryptionService { shared.encryptionService }
    public static var selectProofJwtKeyBinding: KotlinSuspendFunction1 { shared.selectProofJwtKeyBinding }
}

public enum ClockAdapter {
    private static var shared: ClockAdapterBridge { ClockAdapterBridge.shared }
    public static var system: KotlinClock { shared.system }
}

/// Native Swift defaults for `OpenId4VciClient`, bundled into the framework by SKIE.
public struct OpenId4VciClientAdapter {
    public let client: OpenId4VciClient

    /// The first proof creator accepted by the issuer for a credential is used. The `client_id` that issues proofs
    /// belongs to each proof creator, e.g. `JwtProofCreator`, and has to be the one of the OAuth 2.0 client.
    public init(
        encryptionService: WalletEncryptionService = OpenId4VciClientDefaults.encryptionService,
        proofCreators: [ProofCreator]
    ) {
        client = OpenId4VciClient(encryptionService: encryptionService, proofCreators: proofCreators)
    }

    public func buildAuthorizationDetails(
        credentialConfigurationId: String,
        authorizationServers: Set<String>? = nil
    ) -> Set<OpenIdAuthorizationDetails> {
        client.buildAuthorizationDetails(
            credentialConfigurationId: credentialConfigurationId,
            authorizationServers: authorizationServers
        )
    }

    public func buildAuthorizationDetails(
        credentialConfigurationIds: Set<String>,
        authorizationServers: Set<String>? = nil
    ) -> Set<OpenIdAuthorizationDetails> {
        client.buildAuthorizationDetails(
            credentialConfigurationIds: credentialConfigurationIds,
            authorizationServers: authorizationServers
        )
    }

    /// The proof clock and `client_id` are those of the proof creators.
    @available(iOS 13, macOS 10.15, watchOS 6, tvOS 13, *)
    public func createCredential(
        tokenResponse: TokenResponseParameters,
        metadata: IssuerMetadata,
        credentialFormat: SupportedCredentialFormat,
        clientNonce: String? = nil,
        previouslyRequestedScope: String? = nil
    ) async throws -> [OpenId4VciClientCredentialRequest] {
        let result = try await client.createCredential(
            tokenResponse: tokenResponse,
            metadata: metadata,
            credentialFormat: credentialFormat,
            clientNonce: clientNonce,
            previouslyRequestedScope: previouslyRequestedScope
        )
        return try callbackArgument(kotlinValue(result), as: [OpenId4VciClientCredentialRequest].self)
    }

    /// The requests the access token grants for `credentialFormats`, still without proofs and encryption.
    /// Create each with its own `c_nonce` with `createCredential(request:metadata:clientNonce:)`.
    /// Throws if the token grants none of `credentialFormats`.
    public func prepareCredentialRequests(
        tokenResponse: TokenResponseParameters,
        metadata: IssuerMetadata,
        credentialFormats: [SupportedCredentialFormat],
        previouslyRequestedScope: String? = nil
    ) throws -> [OpenId4VciClient.PreparedCredentialRequest] {
        try client.prepareCredentialRequests(
            tokenResponse: tokenResponse,
            metadata: metadata,
            credentialFormats: credentialFormats,
            previouslyRequestedScope: previouslyRequestedScope
        ).swiftResult(as: [OpenId4VciClient.PreparedCredentialRequest].self).get()
    }

    /// The requests the access token grants for all its credentials, still without proofs and encryption.
    /// Throws if the token grants none.
    public func prepareCredentialRequests(
        tokenResponse: TokenResponseParameters,
        metadata: IssuerMetadata,
        previouslyRequestedScope: String? = nil
    ) throws -> [OpenId4VciClient.PreparedCredentialRequest] {
        try client.prepareCredentialRequests(
            tokenResponse: tokenResponse,
            metadata: metadata,
            previouslyRequestedScope: previouslyRequestedScope
        ).swiftResult(as: [OpenId4VciClient.PreparedCredentialRequest].self).get()
    }

    /// One request per `credential_configuration_id`, without a token response. Only use this when the token response
    /// has no `credential_identifiers`, which the requests would then have to use (OpenID4VCI 1.0, 8.2).
    /// Throws for an identifier that `metadata` does not list.
    public func prepareCredentialRequests(
        credentialConfigurationIds: Set<String>,
        metadata: IssuerMetadata
    ) throws -> [OpenId4VciClient.PreparedCredentialRequest] {
        try client.prepareCredentialRequests(
            credentialConfigurationIds: credentialConfigurationIds,
            metadata: metadata
        ).swiftResult(as: [OpenId4VciClient.PreparedCredentialRequest].self).get()
    }

    /// Creates the request for one prepared credential, with a proof from the first matching proof creator.
    /// Call it right before sending, with a fresh `clientNonce` for each request.
    @available(iOS 13, macOS 10.15, watchOS 6, tvOS 13, *)
    public func createCredential(
        request: OpenId4VciClient.PreparedCredentialRequest,
        metadata: IssuerMetadata,
        clientNonce: String? = nil
    ) async throws -> OpenId4VciClientCredentialRequest {
        try await client.createCredential(
            request: request,
            metadata: metadata,
            clientNonce: clientNonce
        ).swiftResult(as: OpenId4VciClientCredentialRequest.self).get()
    }

    /// Creates the request for exactly one `credential_configuration_id`, without a token response. Only use this
    /// when the token response has no `credential_identifiers` (OpenID4VCI 1.0, 8.2).
    @available(iOS 13, macOS 10.15, watchOS 6, tvOS 13, *)
    public func createCredential(
        metadata: IssuerMetadata,
        credentialConfigurationId: String,
        clientNonce: String? = nil
    ) async throws -> OpenId4VciClientCredentialRequest {
        try await client.createCredential(
            metadata: metadata,
            credentialConfigurationId: credentialConfigurationId,
            clientNonce: clientNonce
        ).swiftResult(as: OpenId4VciClientCredentialRequest.self).get()
    }

    /// One `ReceivedCredential` per credential of the issuer's `response` to `request`, also for one that can not be
    /// decoded (`ReceivedCredentialUndecodable`). Validates nothing: prepare the storage of each one with
    /// `prepareCredentialStorage`, which validates it. Throws only for the response itself, e.g. if it is not encrypted
    /// exactly when `request` asked for an encrypted response.
    /// - Parameter isEncrypted: whether `response` is a compact JWE, i.e. its media type is `application/jwt`.
    @available(iOS 13, macOS 10.15, watchOS 6, tvOS 13, *)
    public func decodeCredentialResponse(
        response: String,
        isEncrypted: Bool,
        request: OpenId4VciClientCredentialRequest,
        representation: ConstantIndex.CredentialRepresentation
    ) async throws -> [ReceivedCredential] {
        try await client.decodeCredentialResponse(
            response: response, isEncrypted: isEncrypted, request: request, representation: representation
        ).swiftResult(as: [ReceivedCredential].self).get()
    }

    /// Like `decodeCredentialResponse(response:isEncrypted:request:representation:)`, for an already parsed response.
    @available(iOS 13, macOS 10.15, watchOS 6, tvOS 13, *)
    public func decodeCredentialResponse(
        response: OpenId4VciServerCredentialResponse,
        request: OpenId4VciClientCredentialRequest,
        representation: ConstantIndex.CredentialRepresentation
    ) async throws -> [ReceivedCredential] {
        try await client.decodeCredentialResponse(
            response: response, request: request, representation: representation
        ).swiftResult(as: [ReceivedCredential].self).get()
    }
}

public extension JwtProofCreator {
    /// Matches Kotlin's defaults: the `jwk` key binding and, unless given, the system clock.
    /// Pass `selectProofJwtKeyBinding` with the full initializer to reference the key by `kid`.
    /// `clientId` issues the proofs, and has to be the `client_id` of the OAuth 2.0 client.
    convenience init(
        keyMaterial: KeyMaterial,
        clientId: String,
        loadKeyAttestation: KotlinSuspendFunction1? = nil,
        clock: KotlinClock = ClockAdapter.system
    ) {
        self.init(
            keyMaterial: keyMaterial,
            clientId: clientId,
            loadKeyAttestation: loadKeyAttestation,
            selectProofJwtKeyBinding: OpenId4VciClientDefaults.selectProofJwtKeyBinding,
            clock: clock
        )
    }
}

public extension OpenId4VciClient.RequestOptions {
    static func create(
        credentialScheme: CredentialScheme,
        representation: ConstantIndex.CredentialRepresentation = .plainJwt,
        state: String = UUID().uuidString.lowercased()
    ) -> OpenId4VciClient.RequestOptions {
        OpenId4VciClient.RequestOptions(
            credentialScheme: credentialScheme,
            representation: representation,
            state: state
        )
    }
}
