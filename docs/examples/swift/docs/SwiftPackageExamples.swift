// The manual's Swift examples (docs/docs/guides/ios.md), the test target VckIosSwiftExamples of Package.swift.
// Run on an iOS simulator with .github/scripts/test-swift-package.sh, as the swiftRunner of the test matrix does.

import Testing
import Foundation
import Security
import VckIosSwift

/// A credential store of the app, here in memory.
final class InMemorySwiftCredentialStore: SwiftCredentialStore {
    private var entries: [SubjectCredentialStoreStoreEntry] = []

    func getCredentials(credentialSchemes: [CredentialScheme]?) async throws -> [SubjectCredentialStoreStoreEntry] {
        entries
    }

    func storeCredential(entry: SubjectCredentialStoreStoreEntry) async throws -> SubjectCredentialStoreStoreEntry {
        entries.append(entry)
        return entry
    }
}

/// A request for the given name of a PID, passed by value, as an `OpenId4VpVerifier` with the client identifier
/// prefix `redirect_uri` creates it: preparing the response sends no HTTP request.
private let requestForGivenName = "openid4vp://authorize?response_type=vp_token"
    + "&client_id=redirect_uri%3Ahttps%3A%2F%2Fverifier.example%2Fcallback"
    + "&redirect_uri=https%3A%2F%2Fverifier.example%2Fcallback"
    + "&state=be9b32f1-de95-45bb-96fd-b8649c9ffca3&nonce=a4980876-9630-45f5-b5e5-144101ebd7f5"
    + "&client_metadata=%7B%22vp_formats_supported%22%3A%7B%22jwt_vc_json%22%3A%7B%22alg_values%22%3A%5B%22ES256%22"
    + "%5D%7D%2C%22dc%2Bsd-jwt%22%3A%7B%22sd-jwt_alg_values%22%3A%5B%22ES256%22%5D%2C%22kb-jwt_alg_values%22%3A%5B"
    + "%22ES256%22%5D%7D%2C%22mso_mdoc%22%3A%7B%22issuerauth_alg_values%22%3A%5B-7%5D%2C%22deviceauth_alg_values%22"
    + "%3A%5B-7%5D%7D%7D%7D"
    + "&dcql_query=%7B%22credentials%22%3A%5B%7B%22id%22%3A%225fc98b00-0066-4e21-8a49-745da6d6a9cd%22%2C%22meta%22"
    + "%3A%7B%22vct_values%22%3A%5B%22urn%3Aeudi%3Apid%3A1%22%5D%7D%2C%22claims%22%3A%5B%7B%22path%22%3A%5B"
    + "%22given_name%22%5D%7D%5D%2C%22multiple%22%3Afalse%2C%22require_cryptographic_holder_binding%22%3Atrue"
    + "%2C%22format%22%3A%22dc%2Bsd-jwt%22%7D%5D%7D&response_mode=fragment"

/// A P-256 key, as an app would create it in the Keychain or the Secure Enclave.
private func createSecKey() throws -> SecKey {
    let attributes: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeySizeInBits as String: 256,
    ]
    var error: Unmanaged<CFError>?
    guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
        throw error!.takeRetainedValue() as Error
    }
    return key
}

private let issuerMetadataJson = #"""
    {"credential_issuer":"https://issuer.example","credential_endpoint":"https://issuer.example/credential",
     "credential_configurations_supported":{"pid":{"format":"dc+sd-jwt","vct":"urn:example:pid",
        "scope":"pid","proof_types_supported":{"attestation":{"proof_signing_alg_values_supported":["ES256"]}}}}}
    """#

/// The context of an issuance interrupted by the login in the browser.
private func provisioningContext() throws -> ProvisioningContext {
    let issuerMetadata = try JoseCodec<IssuerMetadata>(serializer: IssuerMetadata.companion.serializer())
        .decode(data: Data(issuerMetadataJson.utf8))
    let format = try #require(issuerMetadata.supportedCredentialConfigurations["pid"])
    let credential = CredentialIdentifierInfo(
        issuerMetadata: issuerMetadata, credentialIdentifier: "pid", supportedCredentialFormat: format, issuer: nil
    )
    let oauthMetadata = try JoseCodec<OAuth2AuthorizationServerMetadata>(
        serializer: OAuth2AuthorizationServerMetadata.companion.serializer()
    ).decode(data: Data(#"{"issuer":"https://auth.example","token_endpoint":"https://auth.example/token"}"#.utf8))
    return ProvisioningContext(
        state: "state", credential: credential, credentials: [credential], oauthMetadata: oauthMetadata,
        issuerMetadata: issuerMetadata, reissuingStoreEntryId: nil
    )
}

/// A key attestation as the wallet provider would return it; parsed only, its signature is not verified.
private func keyAttestationJws() throws -> String {
    func base64url(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
    let jwk = try JoseCodec<JsonWebKey>(serializer: JsonWebKey.companion.serializer())
        .encode(value: KotlinDefaults.ephemeralKey.jsonWebKey)
    let header = base64url(Data(#"{"alg":"ES256"}"#.utf8))
    let payload = base64url(Data("""
        {"iat":0,"nonce":"nonce","attested_keys":[\(String(decoding: jwk, as: UTF8.self))]}
        """.utf8))
    return "\(header).\(payload).\(base64url(Data(repeating: 1, count: 64)))"
}

struct SwiftPackageExamples {

    // HttpExchange.run(as:) needs iOS 15, the package supports iOS 14
    @available(iOS 15, *)
    @Test func presentWithSwift() async throws {
        let secKey = try createSecKey()
        let mySwiftCredentialStore = InMemorySwiftCredentialStore()
        let requestUrl = requestForGivenName

        // --8<-- [start:swift-openid4vp-holder]
    /* (1)! */let keyMaterial = try kotlinValue(KeyMaterialAdapter.shared.fromSecKey(privateKey: Unmanaged.passUnretained(secKey).toOpaque()))!
    /* (2)! */let store = SubjectCredentialStoreAdapter(mySwiftCredentialStore)
        let holder = OpenId4VpHolderBuilder(keyMaterial: keyMaterial, subjectCredentialStore: store).build()
        let client = OpenId4VpProtocolClient(openId4VpHolder: holder)
    /* (3)! */let state = try await client.prepareAuthorizationResponse(input: requestUrl).run(as: AuthorizationResponsePreparationState.self)
        // --8<-- [end:swift-openid4vp-holder]

        #expect(state.credentialPresentationRequest != nil)
    }

    @Test func persistTheProvisioningContext() throws {
        let context = try provisioningContext()

        // --8<-- [start:swift-jose-codec]
        let codec = JoseCodec<ProvisioningContext>(serializer: ProvisioningContext.companion.serializer())
        let data = try codec.encode(value: context)
        // --8<-- [end:swift-jose-codec]

        #expect(try codec.decode(data: data) == context)
    }

    @Test func parseAKeyAttestation() throws {
        let response = try keyAttestationJws()

        // --8<-- [start:swift-jws-compact-codec]
        let keyAttestation = try JwsCompactCodec<KeyAttestationJwt>(serializer: KeyAttestationJwt.companion.serializer())
            .decodeFromString(string: response)
        // --8<-- [end:swift-jws-compact-codec]

        #expect(keyAttestation.payload?.nonce == "nonce")
    }
}
