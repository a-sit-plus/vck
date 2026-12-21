# iOS and the Swift Package

iOS apps use VC-K as a Swift package, without a Kotlin toolchain. In Xcode, add the package
`https://github.com/a-sit-plus/vck` and select the product `VckIos`, or depend on it in your `Package.swift`: the
package `vck` from version 10.0.0, product `VckIos`.
{ .vck-lead }

## What It Contains

The package ships `VckIos.xcframework`, which exports all VC-K modules and Signum to Swift, and the Swift target
`VckIosSwift` with helpers for Swift callers. `import VckIosSwift` imports both, which gives you, for example:

* `KeyMaterialAdapter.fromSecKey`, to sign with a key held in the Keychain or the Secure Enclave,
* `HolderAgentBuilder` and `OpenId4VpHolderBuilder`,
* factories with Swift default arguments, like `ValidationPolicy.create` and `OpenId4VciClientAdapter`,
* `SwiftCredentialStore`, to implement a credential store in Swift,
* `HttpExchange.run(as:)`, to send the requests of the protocol clients with `URLSession`.

## Present Credentials from Swift

```swift
--8<-- "docs/SwiftPackageExamples.swift:swift-openid4vp-holder"
```

1. The private key stays in the Keychain or the Secure Enclave.
2. Your credential store, implemented in Swift.
3. Sends the requests of the exchange with `URLSession`.

## Encode and Decode

Encode and decode any serializable type with `JoseCodec` (JSON) or `CoseCodec` (CBOR), e.g. to persist store entries
or the state of a flow interrupted by the browser:

```swift
--8<-- "docs/SwiftPackageExamples.swift:swift-jose-codec"
```

Parse a compact JWS with `JwsCompactCodec`, e.g. a key attestation from the wallet provider, without verifying it:

```swift
--8<-- "docs/SwiftPackageExamples.swift:swift-jws-compact-codec"
```

## Demo App

The demo app in [a-sit-plus/vck-ios]({{ config.extra.links.vck_ios_demo }}) shows issuance and presentation with this
package.
