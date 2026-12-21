// DRAFT, not compiled yet: see docs/examples-draft/README.md
import VckIosSwift

func presentWithSwift() async throws {
    // --8<-- [start:swift-openid4vp-holder]
/* (1)! */let keyMaterial = try kotlinValue(KeyMaterialAdapter.shared.fromSecKey(privateKey: Unmanaged.passUnretained(secKey).toOpaque()))!
/* (2)! */let store = SubjectCredentialStoreAdapter(mySwiftCredentialStore)
    let holder = OpenId4VpHolderBuilder(keyMaterial: keyMaterial, subjectCredentialStore: store).build()
    let client = OpenId4VpProtocolClient(openId4VpHolder: holder)
/* (3)! */let state = try await client.prepareAuthorizationResponse(input: requestUrl).run(as: AuthorizationResponsePreparationState.self)
    // --8<-- [end:swift-openid4vp-holder]
}

func codecs() throws {
    // --8<-- [start:swift-jose-codec]
    let codec = JoseCodec<ProvisioningContext>(serializer: ProvisioningContext.companion.serializer())
    let data = try codec.encode(value: context)
    // --8<-- [end:swift-jose-codec]

    // --8<-- [start:swift-jws-compact-codec]
    let keyAttestation = try JwsCompactCodec<KeyAttestationJwt>(serializer: KeyAttestationJwt.companion.serializer())
        .decodeFromString(string: response)
    // --8<-- [end:swift-jws-compact-codec]
}
