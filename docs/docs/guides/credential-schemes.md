# Credential Schemes

A credential scheme describes a credential type, such as the EU PID or the mobile driving licence: its identifiers in
each format and its claims. No scheme is known until your application registers it. Schemes are derived from
[SD-JWT VC type metadata]({{ config.extra.links.sd_jwt_vc }}) documents and resolved through
`AttributeIndex`.
{ .vck-lead }

## How Lookup Works

Register one or more `CredentialMetadataRegistry` instances once at startup. On a lookup miss, `AttributeIndex`
consults them, builds the scheme, and caches it. Two registries can coexist:

* a `StaticCredentialMetadataRegistry` for documents **bundled in code**: offline and authoritative, preloaded so that
  they win on lookup;
* a `RemoteCredentialMetadataRegistry` that **fetches documents over HTTP** for everything else.

We host the documents in the [credentials collection]({{ config.extra.links.credentials_collection }}).

## Bundle Documents in Code

```kotlin
--8<-- "docs/CredentialSchemeExamples.kt:schemes-static-registry"
```

1. The EU PID in ISO mdoc and SD-JWT VC format, and the mobile driving licence.
2. The URL of each document's hosted copy. It becomes the scheme's `schemaUri`.

## Fetch Documents on Demand

```kotlin
--8<-- "docs/RemoteCredentialMetadataExamples.kt:schemes-remote-registry"
```

1. One `vct` to URL entry per published document. SD-JWT VC types resolve directly, as their identifier is the `vct`.
2. ISO mdoc has no direct `vct` fallback, so its doctype has to be aliased to the document's `vct`.

## Value Serializers for ISO mdoc

ISO mdoc credentials with values that are not primitive additionally need their CBOR and JSON value serializers
registered from code. Schemes whose values are all primitive, such as the all-boolean age verification, need none.

```kotlin
--8<-- "docs/CredentialSchemeExamples.kt:schemes-serializers"
```

## Ready-Made Schemes

Libraries implementing credential schemes register themselves with `LibraryInitializer.registerExtensionLibrary()`. See
our implementations of the [EU PID]({{ config.extra.links.credential_eu_pid }}) and the
[mobile driving licence]({{ config.extra.links.credential_mdl }}), and the
[credentials collection]({{ config.extra.links.credentials_collection }}) for all credentials built on VC-K.

