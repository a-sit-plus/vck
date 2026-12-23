# Changelog

Release 11.0.0 (unreleased):

Migrates to Signum 4: digests, MACs, signatures and ephemeral keys are suspending, and JOSE and COSE use Signum's typed
views, with the headers and claims VC-K models by use case (e.g. `JwsHeaderRfc7515`, `JwtPayloadDpop`,
`CoseHeaderMdoc`).

- Signum 4, general API changes:
    - BREAKING: Update to Signum 4.0.0-alpha, Supreme 1.0.0-alpha and KmmResult 2.0.0. Every module now depends on
      `indispensable-pkix`, and on awesn1 0.11.1 (`core`, `crypto`, `oids`) and kotlinx-datetime directly, which the old
      _Indispensable_ exported
    - Add `LibraryInitializer.installSignum()`, which installs every Signum provider VC-K needs (Supreme, PKIX, JOSE,
      COSE). Applications must call it at startup, before the first Signum operation and before decoding stored
      credentials: a key decoded before its provider is installed keeps an unknown algorithm, and without PKIX, X.509
      extensions, subject alternative names and attributes do not decode to typed values
    - BREAKING: VC-K's API uses the renamed Signum types, without deprecated aliases: `PublicKey` (was
      `CryptoPublicKey`), `EcdsaPublicKey` and `RsaPublicKey` (was `CryptoPublicKey.EC` and `.RSA`), `PrivateKey`,
      `Signature`, `Certificate` (was `X509Certificate`), `SignatureAlgorithm`, `EcdsaAlgorithm` and `Signer` in
      `at.asitplus.signum.indispensable.sign`, `ECDSASigner` (was `Signer.ECDSA`), `Digest` and `WellKnownDigest` in
      `…indispensable.digest`. ASN.1 types such as `ObjectIdentifier` and `Asn1Element` come from `at.asitplus.awesn1`
    - BREAKING: `X509SignatureAlgorithm` is gone: `RqesWalletService.SigningCredential.supportedSigningAlgorithms`,
      `getCscDocumentDigests` and `createSignHashRequestParameters` use `SignatureAlgorithm`, and supported algorithms
      are compared with `equalsCryptographically`, as ECDSA equality now includes the curve
    - Signum 4 has no `entries` for algorithm types, as providers add algorithms at any time: VC-K decodes the
      algorithm identifiers of metadata, e.g. `dpop_signing_alg_values_supported`, and the digest OIDs of CSC hashes
      and QES approval requests through Signum's providers, and still drops unknown ones. Add
      `SUPPORTED_JWE_ENCRYPTION_ALGORITHMS` (`at.asitplus.wallet.lib.jws`), the default
      `supportedJweEncryptionAlgorithms` of `OpenId4VpHolder`, `OpenId4VpVerifier`, `DcApiVerifier` and
      `OpenId4VpKtorHolder`
    - BREAKING: Functions computing digests, MACs or verifying signatures suspend, as Signum's operations do:
      `ByteArray.sha256()`, `ValueDigest.fromIssuerSignedItem`, `SelectiveDisclosureItem.hashDisclosure`,
      `TransactionData.digest`, `TransactionDataBase64Url.digest`, `JweUtils.concatKdf`, and `isIssuerOf` and
      `isTrustedBy` of `Certificate`
    - BREAKING: `EphemeralKeyWithoutCert` and `EphemeralKeyWithSelfSignedCert` are created with a suspending
      `invoke(configure)`, taking a Signum `EphemeralSignerConfiguration` (P-256 with SHA-256 by default), with
      `invoke(signer)`, or with `createBlocking(configure)`, which blocks the calling thread while the key is created,
      e.g. from Java. Their `EphemeralKey` parameter and their `key` property are removed, as Signum removed
      `EphemeralKey`
    - Parameters that default to an ephemeral key keep their defaults, created with `createBlocking()`: constructing
      e.g. an `IssuerAgent`, `OpenId4VpVerifier` or `OAuth2ProtocolClient` without key material blocks while the key
      is created. Pass key material to avoid this
    - BREAKING: `KeyWithSelfSignedCert` and `EphemeralKeyWithSelfSignedCert` take `CertificateExtension`s, and
      `X509Certificate.Companion.generateSelfSignedCertificate` is replaced by
      `Certificate.Companion.generateSelfSignedCertificate`, taking a `SignatureAlgorithm` and `CertificateExtension`s
    - `vck-ios`: Swift apps call `LibraryInitializer.shared.installSignum()` at startup too. Signers of `SignerAdapter`
      and `KeyMaterialAdapter` return `SignatureResult.Failure` for a cancelled or failed unlock only, and throw every
      other error, as `SignatureResult.Error` is gone. They no longer have an `exportPrivateKey`, which always failed
    - BREAKING: Remove `at.asitplus.wallet.lib.procedures.dcql.AuthorityKeyIdentifier`, use
      `at.asitplus.signum.indispensable.pki.extn.AuthorityKeyIdentifier` of _Indispensable PKIX_
    - BREAKING: Remove the data class `at.asitplus.wallet.lib.etsi.BasicConstraints`: `Certificate.basicConstraints`
      returns `at.asitplus.signum.indispensable.pki.extn.BasicConstraints` of _Indispensable PKIX_, with `ca` and
      `pathLenConstraint: UInt?`. It still throws for a duplicate extension, and for one that could not be decoded
    - Subject and authority key identifiers, `BasicConstraints`, the subject alternative names of `x509_san_dns` client
      identifiers and the organization of trust list entries are read from the typed extensions and attributes of
      _Indispensable PKIX_ instead of being decoded by hand
    - Signum's Base64 decoding is strict now: Base64 input with whitespace or line breaks, e.g. in certificates of CSC
      or ETSI data classes, is rejected, and so is base64url input with padding or with trailing bits that are not zero,
      e.g. in a compact JWS or the `lst` of a status list
    - BREAKING: Functions computing digests with the ones above suspend as well: `StoreEntry.SdJwt.fromString`,
      `StoreEntry.getDcApiId()`, `calcDcApiId()` of `vck-openid`, `SdJwtCreator.toSdJsonObject` and `toIntSdJsonObject`,
      `CredentialToJsonConverter.toJsonElement`, `IsoMdocDcapiResponseBuilder.sessionTranscriptFor`, and
      `DcApiVerifier.createDcApiSessionTranscriptAnnexC`. `SdJwtDecoded(sdJwtSigned)` and
      `ClientIdScheme.CertificateHash(chain, redirectUri)` are suspending `invoke` functions of their companions; the
      constructor of `CertificateHash` is private. `StoreEntry.SdJwt.decoded` is a suspending function `decoded()`,
      which keeps its result
- Signum 4, JOSE and COSE:
    - BREAKING: Signum 4 removed the JOSE and COSE models VC-K's API is built on. VC-K models JOSE headers and JWT
      claims by use case, in `at.asitplus.wallet.lib.jws` of `openid-data-classes`, where Signum 3's `JwsHeader` and
      `JsonWebToken` had the members of all use cases. They implement Signum 4's `JwsHeader` and `JwtPayload`, and
      keep the wire names:
        - `JwsHeaderRfc7515` has the registered members of RFC 7515, `crit` included, for every JWS whose header has
          no extension member, e.g. VC-JWTs, VP-JWTs, key binding JWTs, status list tokens, DPoP proofs, client
          attestations, access tokens and signed metadata
        - `JwsHeaderOpenId4VciProof` adds `keyAttestation` (`key_attestation`) for key proofs of type `jwt`,
          `JwsHeaderOpenId4VpRequest` adds `verifierAttestation` (`jwt`, was `attestationJwt`) for request objects,
          and `JwsHeaderSdJwtVc` adds `vcTypeMetadata` (`vctm`) for the issuer-signed JWT of an SD-JWT VC
        - `JwtPayloadOpenId4VciProof`, `JwtPayloadDpop`, `JwtPayloadClientAttestation`,
          `JwtPayloadClientAttestationPop`, `JwtPayloadVerifierAttestation`, `JwtPayloadKeyAttestation` (was
          `KeyAttestationJwt`) and `JwtPayloadCscAccountToken` have the claims of their use case, and return `null`
          for the other registered claims of `JwtPayload`. `ConfirmationClaim`, `ClientStatus` and `KeyStorageStatus`
          keep their names
        - Claims their specification marks REQUIRED are not nullable, e.g. `sub`, `exp` and `cnf` of client
          attestations, `aud`, `jti` and `iat` of their PoPs, `aud` and `iat` of key proofs, `jti`, `htm`, `htu` and
          `iat` of DPoP proofs, and `iss`, `sub`, `exp` and `cnf` of verifier attestations. A JWT that lacks one does
          not decode, and is rejected with the error of its protocol: `invalid_dpop_proof`, `invalid_client`,
          `invalid_proof`, or `invalid_request` for a verifier attestation
        - `JwtPayloadDpop.httpMethod` is a ktor `HttpMethod`, written with the new
          `at.asitplus.openid.HttpMethodSerializer`, and `httpTargetUrl` a ktor `Url` without query and fragment, see
          `JwtPayloadDpop.httpTargetUri`. `BuildDPoPHeader` writes `htu` without query and fragment, and DPoP proofs
          are accepted for a request whose URL has them (RFC 9449, 4.2, 4.3)
        - Verifier attestations have `iss` (`JwtPayloadVerifierAttestation.issuer`) and `iat` (`issuedAt`), as
          OpenID4VP 1.0, Section 12, defines them. CSC account tokens have the claims of CSC API 2.0.0.2, Section
          8.4.1: `sub`, `iat`, `jti`, `iss` and `azp` (`JwtPayloadCscAccountToken.authorizedParty`), but no longer
          `aud`, `nbf` and `exp`
        - A `DPoP`, `OAuth-Client-Attestation` or `OAuth-Client-Attestation-PoP` header that is present but does not
          decode, or is present more than once, is rejected, where `SimpleAuthorizationService` ignored such a `DPoP`
          header until it issued a token, and `AttestationBasedClientAuthenticationService` such a PoP if it accepts
          `DpopCombined`. `RequestInfo.dpop`, `clientAttestation` and `clientAttestationPop` remain `null` for them
        - The derived helpers are VC-K extensions: `JwsHeader.publicKey`,
          `JwsHeaderOpenId4VciProof.keyAttestationParsed`, `JwsHeaderOpenId4VpRequest.verifierAttestationParsed`, and
          `JwsCompact.Raw.decodeProtectedHeader<H>()` instead of `jwsHeader`
    - BREAKING: Remove the members no use case of VC-K has: `nbf`, `iat`, `exp` and `client_id` of headers, the
      deprecated `eudi_wallet_info` of client and key attestations, with `EudiWalletInfo`, `GeneralInfo` and
      `KeyStorageInfo`, and the deprecated top-level `status` of client attestations, which EUDI TS3 replaced with
      `client_status` and draft-ietf-oauth-attestation-based-client-auth-10 does not define. Key attestations keep
      `status` (`JwtPayloadKeyAttestation.status`, OpenID4VCI 1.0, Appendix D.1), no longer deprecated, and no longer
      have `iss`, `sub`, `aud` and `nbf`. Verifier attestations have `redirect_uris`
      (`JwtPayloadVerifierAttestation.redirectUris`, OpenID4VP 1.0, Section 5.9.3)
    - BREAKING: VC-K's API uses Signum's typed view `JwsCompact<H, P>`, with the header `H` of its use case, instead of
      `JwsCompactTyped<P>`: read `header`, `payload` and the wire form `raw` of the view, instead of `jws.jwsHeader`,
      `payload` and `jws`. This affects e.g. `Issuer.IssuedCredential.VcJwt.signedVcJws`,
      `Holder.StoreCredentialInput.Vc.signedVcJws`, `CreatePresentationResult.VpJws.jwsSigned`,
      `ValidatedCredential.VcJwt.signed`, `ValidatedPresentation.SdJwt.keyBinding`,
      `ResponseParametersFrom.JwsSigned.jwsSigned`, `StatusListJwt.value`, `StatusIssuer.issueStatusListJwt`,
      `OpenId4VciServer.signedMetadata`, `WrpRequestData.WrpJwtRegistrationCertificate.jwsTyped`,
      `KeyAttestationValidator.validate`, `ClientIdScheme.VerifierAttestation` (`JwtPayloadVerifierAttestation`), and
      the `loadKeyAttestation` of `JwtProofCreator` and `AttestationProofCreator` (`JwtPayloadKeyAttestation`), all
      with a `JwsHeaderRfc7515`
    - BREAKING: JWT payloads that were `JsonWebToken` have the type of their use case: `accountToken` of
      `AuthenticationRequestParameters` and `OAuth2RqesParameters.Optional` (`JwtPayloadCscAccountToken`),
      `RequestInfo.dpop` and `BuildDPoPHeader` (`JwtPayloadDpop`), `RequestInfo.clientAttestation`,
      `ClientAttestation.loadInstanceAttestation`, `BuildClientAttestationJwt` and `ClientAttestationValidator.validate`
      (`JwtPayloadClientAttestation`), and `RequestInfo.clientAttestationPop` and `BuildClientAttestationPoPJwt`
      (`JwtPayloadClientAttestationPop`)
    - BREAKING: Containers of JWS hold the wire forms `JwsCompact.Raw`, `JwsGeneral.Raw` or `JwsRaw` instead of
      `JwsCompact`, `JwsGeneral` or `JWS`: `SdJwtSigned.jws` (and the `jws` of `SdJwtSigned.issued` and `presented`),
      `CredentialRequestProofContainer.jwt` and `attestation`, `ServerResponse.documentsJws`, the `request` of
      `DigitalCredentialGetRequest.OpenId4Vp.SignedDataElement` and `MultiSignedDataElement`, and
      `RequestParametersFrom.Jws.jws`. `SdJwtSigned.keyBindingJws` (`JwsHeaderRfc7515`),
      `CredentialRequestProofContainer.jwtParsed` (`JwsHeaderOpenId4VciProof`) and `attestationParsed`, and
      `TokenIntrospectionJwtResponse.value` are typed views `JwsCompact<H, P>`
    - BREAKING: `RequestParametersFrom.RequestParametersSigned` exposes `jws: JwsRaw`, the request object as received,
      instead of `jwsTyped`. `OpenId4VpDcApiSigned` and `OpenId4VpDcApiMultiSigned` keep `jwsTyped`, as
      `JwsCompact<JwsHeaderOpenId4VpRequest, AuthenticationRequestParameters>` and
      `JwsGeneral<JwsHeaderOpenId4VpRequest, AuthenticationRequestParameters>`; `RequestParametersFrom.Jws` has none
    - BREAKING: Remove the deprecated `at.asitplus.openid.JwsTypedSerializerTemplate`, use Signum's
      `JwsTypedSerializerTemplate(headerSerializer, payloadSerializer)` with `jwsCompactSerializer()` or
      `jwsGeneralSerializer()`
    - BREAKING: `SignJwtFun<H, P>`, `SignJwtExtFun<H, P>`, `SignJwt` and `SignJwtExt` take a `KSerializer<P>` instead of
      a `SerializationStrategy<P>` and return a `JwsCompact<H, P>`. `SignJwt` and `SignJwtExt` take the
      `JwsHeaderFactory<H>` that creates the header, which is the companion of each header class, e.g.
      `SignJwtExt(keyMaterial, JwsHeaderCertOrJwk(), JwsHeaderSdJwtVc)`; the function `SignJwt(keyMaterial,
      headerIdentifier)` creates a `JwsHeaderRfc7515` (Java passes `JwsHeaderRfc7515.Companion`). A
      `JwsHeaderIdentifierFun` (e.g. `JwsHeaderClientIdScheme`) returns a `JwsKeyReference` (`Jwk`, `KeyId`, `X5c`,
      `VerifierAttestation` or `None`) instead of modifying a header, and `JwsHeaderModifierFun<H>` modifies the header
      of its use case, e.g. `CredentialToBeIssued.VcSd.modifyHeader` a `JwsHeaderSdJwtVc`. They sign with Signum's
      `JwsSigner`, which refuses a header whose `jwk` is not the signing key's, or that has a `crit` member
    - BREAKING: `certificateChain` (`x5c`) of the JWS headers is a `List<ByteArray>?`, the DER encodings as received,
      as Signum's `JwsHeader` requires. Add `JwsHeader.parseCertificateChain()` to parse them. A JWS with a certificate
      that can not be parsed decodes now, and fails when its signature or chain is checked
    - BREAKING: JWS verification takes any typed view, `JwsCompact<JwsHeader, *>`, instead of a `JwsCompact`:
      `PublicJsonWebKeyLookup`, `VerifyJwsSignatureFun`, `VerifyJwsSignatureWithKeyFun`, `VerifyJwsSignatureWithCnfFun`,
      `VerifyJwsObjectFun`, their implementations, and `SignatureCheck.verify(jws)`. Parse a received JWS with
      `JwsCompact<JwsHeaderRfc7515, P>(string)` or `JwsCompact.Raw(string).typed<JwsHeaderRfc7515, P>()`
    - BREAKING: A received JWS whose `crit` names a member VC-K does not process is rejected (RFC 7515, 4.1.11), where
      `crit` was ignored: `VerifyJwsSignature` processes the members in its new `processedCriticalHeaders` (none by
      default), `VerifyJwsObjectJades` and `VerifyLoTE` process `x5t#o`, and `SignatureCheck.verify(jws)` rejects any
      `crit`
    - BREAKING: The `audience` of JWT claims is a list, as Signum's `JwtPayload` requires, e.g. the `List<String>` of
      `JwtPayloadOpenId4VciProof` and `JwtPayloadClientAttestationPop`. It reads a string or an array (RFC 7519,
      4.1.3) and writes a single audience as a string, so tokens and stored entries keep their form. The key proofs of
      `ProofValidator` and client attestation PoPs pass the audience check if their `aud` contains the expected
      audience, also among others (RFC 7519, 4.1.3)
    - BREAKING: Remove `at.asitplus.openid.JwtAudienceSerializer`, use Signum's
      `at.asitplus.signum.indispensable.josef.io.JwtAudienceSerializer`, which reads and writes the same JSON.
      `TokenIntrospectionResponse.audience` is a `List<String>?` and `TokenIntrospectionJwtPayload.audience` a
      `List<String>`, instead of a `Set<String>`, and `TokenIntrospectionJwtPayload` implements `JwtPayload`
    - JWS names of ECDSA algorithms parse to an algorithm bound to their curve (`ES256` to P-256), COSE identifiers
      such as `-7` to one without a curve: `CredentialRequestProofSupported.supportedSigningAlgorithmsParsed` and
      `ProofKeyRequest.supportedSigningAlgorithms` hold both kinds, compare them with `equalsCryptographically`
    - Signum's `jwkThumbprint` is `urn:ietf:params:oauth:jwk-thumbprint:sha-256:…` (RFC 9278), where Signum 3 wrote
      `sha256`, so `PublicKey.matchesIdentifier` no longer matches a thumbprint with the old prefix
    - BREAKING: `EncryptJweSymmetric` and `DecryptJweSymmetric` take a `SymmetricKey<*>`, as Signum's `SymmetricKey`
      has one type parameter now
    - BREAKING: Signum 4's `CoseHeader` is an interface. VC-K models the COSE header of each standard it uses, in
      `openid-data-classes`, with the parameters VC-K uses: `at.asitplus.iso.CoseHeaderMdoc` (`alg`, `kid`, `x5chain`)
      for the messages of ISO/IEC 18013-5, and, in `at.asitplus.wallet.lib.cbor`, `CoseHeaderStatusList` (`alg`,
      `kid`, `typ`, `x5chain`) for status list tokens and `CoseHeaderWrprc` (`alg`, `typ`, `x5chain`) for
      registration certificates of relying parties. Other parameters, e.g. the content type, `crit` and the IV, are
      not decoded. Their `type` (`typ`) is Signum's `CoseContentType` (was `String`), a media type or a CoAP content
      format. `CoseHeaderLabels` names the labels of these parameters, e.g. to check `unprotectedLabels`
    - BREAKING: VC-K's API uses Signum's typed views `CoseSign1<H, P>` and `CoseMac0<H, P>`, with the header `H` of
      its standard, instead of `CoseSigned<P>` and `CoseMac<P>`: `IssuerSigned.issuerAuth`,
      `DeviceAuth.deviceSignature` and `deviceMac`, `DocRequest.readerAuth`, `DeviceRequest.readerAuthAll`,
      `DeviceSigned.fromDeviceSignedItems` and `calculateIsoDeviceSignature` (`CoseHeaderMdoc`), `StatusListCwt.value`
      and `StatusIssuer.issueStatusListCwt` (`CoseHeaderStatusList`), and
      `WrpRequestData.WrpCwtRegistrationCertificate.cose` (`CoseHeaderWrprc`). A view has one `header` for both
      buckets and the `unprotectedLabels`, instead of `protectedHeader` and `unprotectedHeader`; use
      `signatureInput()`, `macInput()` and `encodeToByteArray()` instead of `prepareCoseSignatureInput()`,
      `prepareCoseMacInput()` and `serialize()`
    - Add `CoseSign1JsonCompatibleSerializer` and `CoseMac0JsonCompatibleSerializer` (with `IssuerAuthSerializer`,
      `CoseSign1BytesSerializer` and `CoseMac0BytesSerializer`), which write a COSE message in JSON as the Base64
      string of its CBOR encoding, as Signum 3 did. The ISO data classes use them, so stored ISO credentials stay
      readable
    - BREAKING: `SignCoseFun<H, P>`, `SignCoseDetachedFun<H, P>`, `MacCoseFun<H, P>` and `MacCoseDetachedFun<H, P>` take
      the `type` of the message, a `CoseContentType?`, instead of `protectedHeader` and `unprotectedHeader`, and a
      non-null `payload` (`SignCoseDetached` and `MacCoseDetached` detach it). `SignCose`, `SignCoseDetached`, `MacCose`
      and `MacCoseDetached` take the `CoseHeaderFactory<H>` that creates the header, which is the companion of each
      header class, e.g. `SignCose(keyMaterial, CoseHeaderMdoc, CoseHeaderNone(), CoseHeaderCertificate())` (Java passes
      `CoseHeaderMdoc.Companion`). Their `protectedHeaderModifier` and `unprotectedHeaderModifier` are
      `protectedHeaderIdentifier` and `unprotectedHeaderIdentifier`: the key reference of the one is protected, that of
      the other is not, and the algorithm always is
    - BREAKING: A `CoseHeaderIdentifierFun` (e.g. `CoseHeaderCertificate`, `CoseHeaderClientIdScheme`) returns a
      `CoseKeyReference`, the key ID for `kid`, the certificate chain for `x5chain`, both or neither, instead of
      modifying a header
    - BREAKING: Remove `CoseUtils` (`calcSignature`, `calcMac`), as Signum 4 assembles no COSE message from parts.
      Sign with `SignCose` or Signum's `CoseSigner.sign1`, compute MACs with `MacCose` or `CoseMacCreator.mac0`
    - BREAKING: COSE verification takes any typed view, `CoseSign1<CoseHeader, P>` or `CoseMac0<CoseHeader, P>`:
      `VerifyCoseSignatureFun`, `VerifyCoseSignatureWithKeyFun`, `VerifyCoseMacWithKeyFun`, `PublicCoseKeyLookup`,
      their implementations, and `SignatureCheck.verify(cose)`. `CoseHeader.publicKey` extends Signum's `CoseHeader`
      interface: a `did:key` in `keyId`, else the leaf of `certificateChain`
    - BREAKING: A COSE message with a parameter in both buckets fails to decode, as Signum 4 rejects it, e.g. one with
      the same `x5chain` in its protected and unprotected header, which `SignatureCheck` accepted
    - BREAKING: The `MobileSecurityObject` in `issuerAuth` must be a byte string with tag 24; one without the tag
      fails to decode
    - A decoded COSE message encodes again to an equal message, with definite lengths and without its outer tag, not
      necessarily to the bytes received: whoever must forward a received message byte for byte keeps those bytes.
      `StatusListCwt.encodeForPublication` writes tag 18 once, also for a token received with the tag
    - Fix: `IssuerSignedItem`, `ZkSignedItem` and `ZkSystemSpec` decode their entries in any order, e.g. an
      `elementValue` before its `elementIdentifier`, and decode with Signum 4's `coseCompliantSerializer`
- Signum 4, CBOR cleanup:
    - VC-K no longer depends on obor (`net.orandja.obor`): it reads CBOR with Signum's `CborRaw`
    - Fix: An `IssuerSignedList` keeps each `IssuerSignedItem` as received, where it kept obor's re-encoding, so the
      digests in the MSO match items in a non-preferred encoding, e.g. a length in more bytes than needed
    - BREAKING: Remove `NormalizedX509Serializer` and `ZkDocumentDataWrapperSerializer`:
      `ZkDocumentData.certificateChain` uses Signum's `X5ChainSerializer`, which reads a single certificate or an
      array of them, and `ZkDocument.zkDocumentDataBytes` keeps the bytes as received, so it encodes byte-exactly again
    - `IdentifierInfoKey` reads an integer key before a text string, and rejects one out of the `Int` range
    - CBOR tags are written through Signum's `CborRaw` (`embedded()` for tag 24, `tagged(18u)` for the status list
      CWT) instead of by hand. Deprecate `wrapInCborTag` and `stripCborTag`, use `CborRaw.deserialize(bytes)` with
      `embedded()`, `tagged(tag)`, `untagged` or `unwrapEmbedded()`
    - BREAKING: Remove `ReserializableByteStringSerializer`: Signum's `ByteStringWrapperSerializer`, the default
      serializer of `ByteStringWrapper`, writes `serialized` itself, so `DocRequest.itemsRequest`,
      `DeviceRequest.deviceRequestInfo` and `DocRequestInfo.docResponseEncryption` keep their bytes as before
    - Element values of an `IssuerSignedItem` or a `ZkSignedItem` without a registered serializer are decoded by
      their CBOR type and tags instead of by trial: a text string tagged as a full-date (1004) is a `LocalDate`, one
      tagged as a date-time (0) an `Instant`, and an untagged one a `String`, also if it looks like a date; a
      single-precision floating point number is a `Float`, and a byte string a `ByteArray`. So an unregistered
      `Instant` survives a round trip. An `IssuerSignedItem` decoded on its own requires `digestID` and
      `elementIdentifier`, as one in an `IssuerSignedList` does
    - Fix: `LocalDateOrInstantSerializer` tags its CBOR text string as a full-date (1004) or a date-time (0), so the
      EU PID's `issuance_date` and `expiry_date` in an mdoc are tagged, and decodes it by its tag. JSON and untagged
      CBOR still tell them apart by the string's length
    - BREAKING: Remove `InstantDescriptor` and `LocalDateDescriptor`, which wrote no tag: `LocalDateOrInstantSerializer`
      writes the tags itself
- Signum 4, crypto agility:
    - Add `DEFAULT_SIGNATURE_ALGORITHM`, ES256 as HAIP 1.0, Section 7 requires, which VC-K uses where no other
      algorithm is configured: for ephemeral keys, the `supportedAlgorithms` of holders and verifiers, the request
      object algorithms of `SimpleAuthorizationService`, and the DPoP and access token algorithms of `TokenService.jwt`
      and `JwtTokenVerificationService`. It replaces the hard-coded ES256, P-256 and SHA-256 defaults
    - `OAuth2ProtocolClient` uses JAR if the authorization server lists the algorithm of the key of
      `OAuth2Client.signPushedAuthorizationRequest` in `request_object_signing_alg_values_supported`, instead of ES256
    - `OpenId4VpHolder.getMatchingCredentials` returns only credentials whose algorithms the verifier accepts by the
      `vp_formats_supported` of its request (OpenID4VP 1.0, Appendix B): the issuer's, and the one of the holder key
      `Holder.holderKeyResolver` resolves for the credential. The holder checks the presentation against the
      algorithms it is actually signed with, instead of against its own `supportedAlgorithms`
    - The verifier rejects a key binding JWT, presentation JWT or device signature signed with an algorithm the
      `kb-jwt_alg_values`, `alg_values` or `deviceauth_alg_values` of its request do not list, see
      `PresentationContext.acceptedAlgorithms`. COSE algorithms match by the rule of OpenID4VP 1.0, B.2.2: ESP256
      accepts an ES256 signature by a P-256 key, as `LegacyCoseHeaderAlgorithmExtractor` writes it
    - Add `acceptsJws` and `acceptsCose` to match algorithms against such values
    - Add `holderKeyAlgorithms` to `OpenId4VpHolder`, advertised as `kb-jwt_alg_values` and `deviceauth_alg_values`,
      defaulting to `supportedAlgorithms`, which are advertised for the issuer signatures and request objects
    - The presentation report names a device key of the MSO that can not be decoded as such, instead of as an issuer
      signature that did not verify
    - `ClientAttestationValidator` accepts a `cnf` key of any type, not only EC and RSA keys
    - Issuer metadata advertises `did:key` (`OpenIdConstants.BINDING_METHOD_DID_KEY`) as binding method of VC-JWT
      credentials, which bind through a `did:key` in `sub` (OpenID4VCI 1.0, 12.2.4), instead of `jwk`
    - `LegacyCoseHeaderAlgorithmExtractor` stays the default: verifiers following OpenID4VP 1.0, B.2.2 accept its
      polymorphic algorithms also when they list the fully-specified ones
- Signum 4, ML-DSA holder keys:
    - BREAKING: VC-K depends on `at.asitplus.signum:supreme-mldsa`, `josef-mldsa` and `cosef-mldsa` 0.1.0 instead of
      `supreme`, `indispensable-josef` and `indispensable-cosef`, which they pull in; `indispensable-pkix` stays.
      Applications that declare these coordinates themselves need the ML-DSA modules' versions to match
    - BREAKING: `LibraryInitializer.installSignum` installs `installSupremeMlDsa`, `installJosefMlDsa` and
      `installCosefMlDsa` instead of `installSupreme`, `installJosef` and `installCosef`. Applications that install the
      Signum providers themselves must install these, or ML-DSA keys decode as unknown algorithms
    - Holder keys may be ML-DSA-65 and ML-DSA-87 keys (RFC 9964): an AKP JWK in `cnf` of an SD-JWT VC, whose key
      binding JWT has `alg` `ML-DSA-65` or `ML-DSA-87`; an AKP COSE_Key as `deviceKey` of an mdoc, whose device
      signature has `alg` -49 or -50; and a `did:key` in `sub` of a VC-JWT. Only the SD-JWT VC is standardized:
      ISO/IEC 18013-5 approves no ML-DSA algorithm, and the `did:key` multicodecs of ML-DSA keys are a draft.
      Verifiers accept them if their `supportedAlgorithms` list the algorithm, issuers if the `supportedAlgorithms` of
      their `ProofValidator` do
    - An mdoc with an ML-DSA device key has no device MAC, which needs an EC device key for ECDH: verifiers reject a
      device MAC for it
    - ML-DSA-44 is not supported: Signum decodes its keys as an unknown algorithm
- ISO/IEC FDIS 18013-5:2026:
    - Fix: `IssuerAgent` issues mdocs with a `validUntil` without a fraction of seconds (11.3.4)
    - Fix: `VerifiablePresentationFactory` leaves out `documents`, `zkDocuments` and the issuer-signed `nameSpaces` if
      they are empty, instead of encoding an empty array or map, which the CDDL does not allow. `IssuerSigned`'s
      `fromIssuerSignedItems` and `fromIssuerSignedLists` leave out name spaces without items
    - BREAKING: `portrait_capture_date` of an mDL is a `tdate`: `MobileDrivingLicence.portraitImageTimestamp` is an
      `Instant` instead of a `LocalDate`. The data element of mDLs issued with a full-date is still decoded, as a
      `LocalDate`
    - Fix: `KeyAuthorization` compares the content of `dataElements`, so that a decoded one equals the encoded one
    - Add `KeyAuthorization.isAuthorized` and `DeviceKeyInfo.findUnauthorizedElements`, for the data elements the
      issuer authorizes the device key to sign or MAC, the `keyAuthorizations` of the MSO (11.3.4)
    - Issuers authorize the device key of an mdoc with the new `CredentialToBeIssued.Iso.keyAuthorizations`
    - BREAKING: `VerifiablePresentationFactory` fails instead of signing data elements the `keyAuthorizations` of the
      mdoc do not contain. So approving a QES with an mdoc (`QesApprovalBinding`) needs a credential that authorizes
      it: mdocs issued before have to be issued again
    - BREAKING: `CredentialValidator` rejects an mdoc `Document` returning device-signed data elements the
      `keyAuthorizations` of its MSO do not contain (11.8.2 step 1)
    - BREAKING: `CredentialValidator` rejects an mdoc whose MSO has been signed (`validityInfo.signed`) outside the
      validity period of its signing certificate (11.8.1 step 5a), as part of the issuer trust, so not with
      `TrustPolicy.IntegrityOnly`. It tolerates the `timeLeeway` of the policy
    - BREAKING: Add `SessionTranscript.Cce` with a `CCEHandover` for concurrent channel engagement (11.7.1), a new
      subtype of the sealed `SessionTranscript`. Such a transcript was decoded as `SessionTranscript.Nfc` before, losing
      the tags of its handover, so that the device authentication over it failed. A handover that mixes tagged and
      untagged byte strings is rejected
    - `DeviceRequest.checkAcceptedDocuments`, and with it `DcApiVerifier`, accepts several documents for a document
      request whose `uniqueDocSetRequired` is `false` (9.2.4), as the holder already returns them
    - BREAKING: Decode non-key-bound mdocs (11.4.2): `MobileSecurityObject.deviceKeyInfo` and `Document.deviceSigned`
      are nullable. Like an SD-JWT VC without `cnf`, such an mdoc is not holder-bound (`StoreEntry.isHolderBound()`):
      `HolderBindingPolicy.RequireNoKey` accepts it, `RequireExpectedKey` rejects it, and DCQL queries requiring
      cryptographic holder binding do not match it
    - `CredentialValidator` accepts a `Document` of a non-key-bound mdoc without device authentication if the request
      requires no holder binding, i.e. for a DCQL query with `require_cryptographic_holder_binding` set to `false`, or
      with the new parameter `requireHolderBinding` of `PresentationContext.forMdoc`. A key-bound mdoc always needs its
      device authentication (9.3.3)
    - Add `DocRequestInfo.nonKeyBoundSupported` (9.2.4.9). A non-key-bound mdoc answers only document requests that set
      it, for the holder and the verifier alike. Add `IsoMdocCredential.isKeyBound`, which `IsoMdocCredential.of` reads
      from the MSO. `DcApiVerifier` accepts non-key-bound mdocs for such document requests, and
      `DCQLQuery.toIso180137AnnexCDeviceRequest` sets it for `require_cryptographic_holder_binding` set to `false`
    - `Holder` presents a non-key-bound mdoc without `deviceSigned` (9.3.3). Like for an SD-JWT VC without `cnf`, this
      fails for transaction data naming its credential query, and also if a ZK proof is required
    - `CredentialValidator` rejects an mDL that is not key-bound, whatever the policy or the request require (12.3)
    - BREAKING: `IssuerAgent` issues mdocs with a `validUntil` not later than the expiry of its signing certificate
      (11.3.4), even if `CredentialToBeIssued.Iso.expiration` is later. The certificate of
      `EphemeralKeyWithSelfSignedCert` is only valid for 30 seconds by default, see its `lifetimeInSeconds`
    - BREAKING: `IssuerAgent` fails to issue mdocs at a time its signing certificate is not valid, as verifiers reject
      them (11.8.1)
    - BREAKING: `DocRequestInfo.docResponseEncryption` contains the new `DocResponseEncryptionParameters` (9.2.4.1),
      with several `recipientCertificates` chains, `matchSameDocuments`, and a `nonce` of any length.
      `EncryptionParameters` stays the structure of ISO/IEC 18013-7 Annex C
    - Fix: `EncryptedDocuments` encodes `docRequestIds`, a list, instead of a single `docRequestID` (9.3.5). Deprecate
      `docRequestId` and the constructor taking it
    - Add `Document.docRequestIds` (9.3.3) and `ZkDocument.docRequestIds` (9.3.4), the document requests a returned
      document satisfies
    - Add the structures for documents of another format than an mdoc, e.g. SD-JWT VCs: `DocRequestInfo.docFormat` and
      `dataElementIdentifierMapping` (9.2.4.10, 9.2.4.11), and `OtherDocument` (9.3.6) in `otherDocuments` of
      `DeviceResponse` and `EncryptedDocumentsPlaintext`. VC-K neither requests nor returns such documents yet
    - Add `DocRequestInfo.transactionData` (9.2.9), whose content the transaction data types define, as `CborRaw`. VC-K
      does not sign it yet
    - BREAKING: Add `SessionTranscript.ReaderQr` for Reader QR engagement, and `SessionTranscript.EncryptedDocuments`
      with an `EncryptedDocumentsHandover` for document response encryption (11.7.1), new subtypes of the sealed
      `SessionTranscript`. They could not be decoded before. A tagged handover is always rejected
    - Deprecate `ServerRequest`, `ServerItemsRequest`, `ServerResponse`, `MobileDrivingLicenceJws` and
      `MobileDrivingLicenceJwsNamespace`, as the FDIS removed server retrieval
    - BREAKING: `DeviceRequest.forUseCases`, and with it `RequestedPresentation.toDeviceRequest()` and
      `DCQLQuery.toIso180137AnnexCDeviceRequest()`, creates a request of version 1.1 with `useCases` if a document
      request has any element of `DocRequestInfo`, e.g. alternative data elements or `issuerIdentifiers` (9.2.2), so
      `DcApiVerifier` signs `readerAuthAll` for it, too. Test this with the wallets you support. Simple requests stay
      in version 1.0: they do not set `uniqueDocSetRequired` to `true` anymore, which is the default in version 1.1
      (9.2.4.4), but only to `false` for `multiple`
    - BREAKING: `Holder` answers an ISO `DeviceRequest` with use cases with a `DeviceResponse` of version 1.1, whose
      documents name the document request they answer in `docRequestIds` (9.3.2, 9.3.3), see the new
      `IsoPresentationParameters.docRequestId`. Other responses stay in version 1.0
    - BREAKING: `DeviceRequest.checkAcceptedDocuments`, and with it `DcApiVerifier`, rejects documents naming a document
      request in `docRequestIds` that they do not answer, see the new `IsoMdocCredential.docRequestIds`. A document
      naming several document requests answers each of them (9.3.3)
    - Fix: An mdoc does not answer a document request for another `docFormat` anymore, for the holder and the verifier
      alike (9.2.8)
    - BREAKING: `Holder` does not match a document request with `docResponseEncryption` anymore, as it can not encrypt
      the document for its recipient yet, and would disclose it to the verifier instead (11.6)
    - BREAKING: `Holder` fails to create a `DeviceResponse` larger than the `maximumResponseSize` of a document request
      it answers (9.2.4.5)
- BREAKING: `IssuerAgent` does not backdate credentials by three minutes anymore. Verifiers have to tolerate the clock
  skew to the issuer, see `ValidationPolicy.timeLeeway`. Deprecate the parameter `issuanceOffset` (in Java
  `issuanceOffsetMilliseconds`), which still backdates credentials if set: pass a `clock` to issue them with
  another date
- Add `requireHolderBinding` to `RequestedCredential`, `true` by default. If `false`, the DCQL query has
  `require_cryptographic_holder_binding` set to `false`, and `RequestedCredential.Mdoc.toDocRequest()` sets
  `nonKeyBoundSupported`, so that credentials not bound to a holder key are accepted as well
- Issuing credentials without a holder key:
    - Add `CredentialScheme.holderKeyBinding`: `REQUIRED` by default, `OPTIONAL`, or `NONE`. Type metadata documents set
      it with `holderKeyBinding` (`required`, `optional`, `none`) in their `vck` extension, see
      `SdJwtTypeMetadataVckExtensions`
    - BREAKING: `subjectPublicKey` of `CredentialToBeIssued`, `Issuer.IssuedCredential`, and all of their subclasses is
      nullable. Without it, `IssuerAgent` issues a non-key-bound mdoc (ISO/IEC FDIS 18013-5:2026, 11.4.2), an SD-JWT VC
      without `cnf` and `sub`, whose `claims` must then contain no `cnf`, or a VC-JWT, whose `credentialSubject` must
      then have no `did:key` as `id`, but only for a scheme with `holderKeyBinding` set to `OPTIONAL` or `NONE`, and
      never for an mDL (12.3). With it, it fails for a scheme with `NONE`
    - Fix: A VC-JWT whose `credentialSubject` has no `id` is encoded without `sub`, instead of with `"sub": null`, and
      one without `sub` can be decoded (`VerifiableCredentialJws`)
    - The metadata of `OpenId4VciServer` lists neither `cryptographic_binding_methods_supported` nor
      `proof_types_supported` for a scheme with `holderKeyBinding` set to `NONE`, so that wallets send no proof
    - `OpenId4VciServer` issues one credential without a holder key for a request without a proof, if the
      `holderKeyBinding` of the scheme is `OPTIONAL` or `NONE`. It rejects a request with a proof with
      `invalid_credential_request` if it is `NONE`, and binds the credentials to the proven keys if it is `OPTIONAL`
    - BREAKING: `CredentialDataProviderInput.subjectPublicKey` is nullable, `null` only for schemes with
      `holderKeyBinding` set to `OPTIONAL` or `NONE`. `OpenId4VciServer` fails if the credential from the
      `CredentialDataProviderFun` is bound to a holder key and should not be, or the other way round


Release 10.0.0:

Removes JSONPath as a dependency, because OpenID4VP relies on DCQL paths only. Strengthens implementation of SD-JWT
processing. Adds typed presentation requests (`RequestedCredential`, `RequestedPresentation`) with claims requested if
available, claim alternatives, and credential sets, replacing the deprecated `RequestOptionsCredential`. Supports the
extended device requests of ISO/IEC DIS 18013-5:2026 (use cases, alternative data elements, issuer identifiers) in the
wallet and the verifier, with their rules in `openid-data-classes` and matches and submissions keyed by `DocRequestId`,
like DCQL, and adds `DcApiRequestOptions` for typed requests over the Digital Credentials API. Adds a module for usage
in Swift apps called `vck-ios`.

- Core:
    - Add `at.asitplus.wallet.lib.BuildProperties.vckVersion`, a compile-time constant generated from `artifactVersion`.
    - Logs each step of the OpenID4VCI, OpenID4VP, OAuth 2.0, Digital Credentials API and RQES flows at level info,
      with a summary of identifiers such as `client_id`, `grant_type` or credential configuration IDs, but without
      secrets or personal data
    - Logs the details of each step at level verbose, i.e. token requests and responses, authorization headers,
      codes, PKCE verifiers, nonces, credentials, presentations and validation reports, and the reasons for rejected
      tokens and grants: enable level verbose only where logs are protected like these secrets
    - Exception messages, and so the `error_description` of OAuth 2.0 error responses, no longer contain access
      tokens, `Authorization` headers, token requests, authorization or pre-authorized codes, PKCE verifiers or
      credentials, which are logged at level verbose instead
- iOS:
    - Add module `vck-ios` and the root `Package.swift`, publishing `VckIos.xcframework` as Swift package from this
      repository, moved from `a-sit-plus/vck-ios`, with its Swift code as target `VckIosSwift`: Adapters for `SecKey`,
      `SecCertificate` and `NSData`, builders for `HolderAgent` and `OpenId4VpHolder`, factories with Swift default
      arguments, `HttpExchange.run(as:)`, `SwiftCredentialStore`, and Swift wrappers for suspend callbacks. The Kotlin
      package is now `at.asitplus.wallet.ios`, Swift names are unchanged. The product `VckIos` contains both
      targets; `import VckIosSwift` imports the Swift adapters and re-exports `VckIos`. Tested in
      `Tests/VckIosSwiftTests`, in CI by the `swiftRunner` of the test matrix
    - Add `JoseCodec` and `CoseCodec` to encode and decode any serializable type from Swift, and `JwsCompactCodec` to
      parse a compact JWS with any serializable payload
    - Add `KotlinDefaults` for Swift with Kotlin's defaults that Swift can not construct (`mapStore`, `ephemeralKey`,
      `ephemeralKeyWithSelfSignedCert`), and `DurationBridge` to pass seconds to `Duration` parameters
    - BREAKING: Compared to `a-sit-plus/vck-ios`:
        - Remove `VckSerializer`, use `JoseCodec` and `CoseCodec`, e.g.
          `JoseCodec<IssuerMetadata>(serializer: IssuerMetadata.companion.serializer())`, and `JwsCompactCodec` for
          compact JWS, e.g. `JwsCompactCodec<KeyAttestationJwt>(serializer: KeyAttestationJwt.companion.serializer())`
        - `OpenId4VpHolderBuilder`, `OpenId4VciClientAdapter` and `OpenId4VciClientDefaults` no longer have a
          `remoteResourceRetriever` (see the removals below)
        - Remove the deprecated `OpenId4VciClientAdapter(keyMaterial:loadKeyAttestation:...)`, use
          `proofCreators: [JwtProofCreator(...), AttestationProofCreator(...)]`, its `service`, and the aliases
          `WalletServiceAdapter` and `WalletServiceDefaults`
        - `SubjectCredentialStoreAdapter` implements only `getCredentials` and `storeCredential(entry:)`, like
          `SubjectCredentialStore`
        - `OpenId4VciClientAdapter` has no `clientId` any more: pass it to `JwtProofCreator(keyMaterial:clientId:...)`,
          which now requires it, and to `protocolClient(clientId:...)`, which no longer takes an `oauth2Client` (use
          `OpenId4VciProtocolClient.create(vciClient:oauth2Client:...)` for that)
        - Remove `OpenId4VciClientDefaults.keyMaterial` and `OpenId4VciProtocolClientDefaults.dpopKeyMaterial`, use
          `KotlinDefaults.ephemeralKey`
        - The demo `BasicWallet`, `BasicWalletFactory` and `WalletProviderClient` are not part of VC-K
- Removals:
    - Remove code elements deprecated in 9.0.0: `Verifier` and its legacy validation classes
    - Remove `RemoteResourceRetrieverFunction` and `RemoteResourceRetrieverInput` as types and parameter values, e.g. in
     `RequestParser` and `OpenId4VciClient`
    - BREAKING: `csc-data-classes` no longer depends on `at.asitplus:jsonpath4k`
    - BREAKING: Remove the constructor `JsonClaimReference(normalizedJsonPath: NormalizedJsonPath)`, use
      `JsonClaimReference(DCQLClaimsPathPointer(...))`
    - BREAKING: Remove `SdJwtTypeMetadataClaimInformationPath.process`, which no code in VC-K used;
      `sd-jwt-type-metadata` no longer depends on `at.asitplus:jsonpath4k`
    - BREAKING: No module depends on `at.asitplus:jsonpath4k` and its transitive `antlr-kotlin-runtime` any more, and
      no XCFramework exports them. Applications that used them through VC-K must declare them
- Validation:
    - BREAKING: Replace the timeliness validators of credentials and their results (`VcJwsTimelinessValidator`,
      `SdJwtTimelinessValidator`, `MdocTimelinessValidator`, `MobileSecurityObjectTimelinessValidator`,
      `VcJwsTimelinessValidationDetails`, `SdJwtTimelinessValidationDetails`, `MdocTimelinessValidationDetails`,
      `MobileSecurityObjectTimelinessValidationSummary`, `CredentialTimelinessValidationSummary`, `TimelinessIndicator`,
      `EntityExpiredError`, `EntityNotYetValidError`) with `ValidityPeriod`: use the `validityPeriod` of a
      `VerifiableCredentialJws`, `VerifiableCredentialSdJwt`, or `MobileSecurityObject`, and check it with
      `ValidityPeriod.check(timeScope, artifact)`. `TimelinessValidation.details` is replaced by `validity`, the period
      the `timeliness` check of a credential has been decided on. A VC-JWT is valid within the JWT's `nbf` and `exp`
      and the credential's `issuanceDate` and `expirationDate`, which its semantics require to agree
    - The timeliness of key and client attestations, signed issuer metadata, request objects, verifier attestations,
      WRPRCs, WRPAC chains, and status list tokens is checked with a `ValidityPeriod` too: their `TimelinessException`
      says "The <artifact> is expired" or "is not yet valid", and carries the whole validity period, as does the one
      of a credential, which carried only the violated bound
    - The validity of certificates in trust checks tolerates the `timeLeeway` of the `ValidationPolicy`, as the
      timeliness checks of the artifacts they sign do: the signers of credentials, status list tokens, key and client
      attestations, and verifier attestations, and the chains of WRPACs and WRPRCs, whose `timeliness` check used no
      leeway either. Add the parameter `leeway` (`Duration.ZERO` by default) to `isTrustedBy`, `isValidAt`,
      `isExpired`, and `isNotYetValid` of `X509Certificate`, and `timeLeeway` to `RelyingPartyValidator.clientTrust`
- SD-JWT:
    - Fix: `SdJwtDecoded.reconstructedJsonObject` holds the claims as RFC 9901, 7.1 step 3 processes them: empty
      objects and arrays are kept, arrays nested in arrays and in array element disclosures are processed, and only
      the top-level `_sd_alg` is removed. It is no longer nullable. `SdJwtDecoded` and the validation of SD-JWT VCs now
      share one implementation
    - Add `SdJwtDecoded.disclosuresByPath` (the position of each disclosed claim as a claims path pointer, counting no
      decoy digests), `arraysWithElementDigests`, `disclosuresFor(pointers)` (the disclosures of the selected claims
      with their ancestors and sub-claims), and `sdJwtSigned`. Add `StoreEntry.SdJwt.decoded`, derived from
      `vcSerialized` on first use and not serialized
    - BREAKING: `ValidatedCredential.SdJwtVc` is constructed from `credential` and `decoded: SdJwtDecoded`; its
      `sdJwtSigned`, `reconstructedJsonObject`, and `disclosures` remain as properties, but are deprecated: read
      `decoded.sdJwtSigned`, `decoded.reconstructedJsonObject`, and `decoded.validDisclosures` instead
    - BREAKING: `SelectiveDisclosureItem.salt` is a `String`, the salt exactly as in the disclosure, as RFC 9901, 4.2.1
      only requires a string: a disclosure whose salt is not base64url, e.g. contains `+`, `/`, `=`, or `.`, is no
      longer rejected. The constructor taking a `ByteArray` salt base64url-encodes it
    - Fix: A disclosure whose salt or claim name is not a JSON string, e.g. a number, a boolean, or `null`, is rejected
      (RFC 9901, 4.2.1) instead of being read as its text
- Status lists:
    - Add: `DefaultZlibService` compression with fixed Huffman codes and back-references (RFC 1951), as Token Status
      List draft 21 section 4.1 recommends, instead of emitting only stored blocks. Data that does not compress is still
      emitted as stored blocks.
- `vck-longfellow`:
    - Upgrade to Multipaz 0.102.0, which moves its Longfellow ZK backend to the more efficient Rust port (accessed
      through JNA). This also fixes Android x86_64 builds of `vck-longfellow`, which previously bundled an incorrect
      32-bit binary for x86_64.
    - Re-enable the Android tests of `vck-longfellow` in the CI test matrix.
- Build:
    - Raise the JVM target to Java 21, because Multipaz 0.102.0 now builds its JVM artifacts for Java 21. Android
      targets stay on Java 17.
- OAuth 2.0:
    - BREAKING: Remove the constructor parameter `supportedSigningAlgorithms` of `SimpleAuthorizationService`
    - Remove support for [OAuth 2.0 Token Exchange](https://datatracker.ietf.org/doc/html/rfc8693) in `TokenService`,
      `SimpleAuthorizationService`, `OAuth2KtorClient` and `OAuth2ProtocolClient`. Deprecate what remains of its API:
      `TokenService.tokenExchange`, `OAuth2ProtocolClient.requestTokenWithTokenExchange`,
      `OAuth2KtorClient.requestTokenWithTokenExchange` and `OAuth2Client.AuthorizationForToken.TokenExchange`
    - `SimpleAuthorizationService` answers unknown grant types, Token Exchange included, with `unsupported_grant_type`
      instead of `invalid_request`
    - Add `TokenIntrospectionResponse.additionalClaims`: members that RFC 7662 does not define, e.g. user claims,
      (de)serialized as top-level members of the response, which were dropped on parsing before.
    - Remove support for calling user info endpoints in `OAuth2ProtocolClient`, `OAuth2KtorClient` and `HttpExchange`,
      as this functionality for using a remote authorization server for the OpenID4VciServer has been migrated to
      call token introspection instead.
    - `RemoteOAuth2AuthorizationServerAdapter.getUserInfo` reads the user claims from the token introspection response,
      or loads them with the new constructor parameter `loadOidcUserInfo` (`LoadOidcUserInfoFun`)
    - Do not turn back the clock 3 minutes when issuing proofs for DPoP and others
- OpenID for Verifiable Presentations client:
    - BREAKING: `RequestParser` no longer fetches request objects passed by reference in `request_uri`:
      `parseRequestParameters` fails with `InvalidRequest` for a request referencing its request object only in
      `request_uri`. Wallets fetch such request objects with `OpenId4VpProtocolClient.prepareAuthorizationResponse`.
- Trust List filtering:
    - In `LoteProfile` deprecate members `statusDeterminationApproach`, `schemeCommunityRules` and `schemeCountryCode`,
      and don't validate their values as it has never been required by the specification.
    - Add `VerifyLoTE` (`VerifyLoTEFun`), verifying a List of Trusted Entities as published, i.e. a compact JAdES
      baseline B signed JWS, against the pinned certificates the scheme operator publishes for its lists, before
      returning the `ListOfTrustedEntities` for `LoTEFilterService` or `LoTETrustAnchorProvider`. It requires the
      Organization of the signing certificate to be a `SchemeOperatorName` of the list, rejects a list whose
      `NextUpdate` is in the past, and optionally one with a lower `LoTESequenceNumber` than the list in force
- DCQL:
    - Fix: `DCQLCredentialQueryIdentifier` and `DCQLClaimsQueryIdentifier` accept only ASCII letters and digits besides
      `_` and `-`, reading the "alphanumeric" characters of OpenID4VP 1.0, 6.1 and 6.3 as ALPHA and DIGIT of RFC 5234,
      instead of every Unicode letter and digit, e.g. `ä`
    - `DCQLCredentialQueryIdentifier.toString()` is the identifier itself, e.g. in error messages
    - Fix: Every claims query of a claim combination has to match, also several queries of one claim, e.g. with
      different `values`, instead of only the first query of each claim: OpenID4VP 1.0 has no rule to ignore duplicate
      claims queries, which its drafts had. An mdoc presentation returns a data element selected by several claims
      queries once (ISO/IEC 18013-5:2021, 8.3.2.1.2.2)
    - Fix: A holder matches DCQL claims queries on the claims of an SD-JWT VC as RFC 9901, 7.1 processes them
      (`SdJwtDecoded.reconstructedJsonObject`), without `_sd` and `_sd_alg` and with empty objects and arrays, and
      presents the disclosures of exactly the selected claims with their ancestors and sub-claims (RFC 9901, 7.2;
      OpenID4VP 1.0, 6.4, 7.3). It no longer discloses another element of an array claim whose issuer added decoy
      digests to it, or that contains an object without disclosed claims, than the one requested. A stored SD-JWT
      that can not be processed matches no credential query, instead of one without claims, and no longer keeps the
      other credentials from being matched: `CredentialToJsonConverter.toJsonElement` throws for it
    - Fix: `DCQLQueryAdapter.checkAcceptedSubmissions` accepts SD-JWT VC claims requested by an index into an array
      that, as issued, contains array element digests, checking the index as a wildcard: the position of a disclosed
      element can not be determined, as withheld elements and decoys can not be told apart (RFC 9901, 4.2.5). An index
      into another array is still checked at its position
    - A credential not satisfying any combination of claims queries fails with an `IllegalArgumentException` naming
      the credential query, with the failure of each combination, instead of a `NoSuchElementException`
    - BREAKING: Fix: `trusted_authorities` of type `aki` match a VC-JWT in the verifier's check (`DCQLQueryAdapter`)
      too, by the certificates of the `x5c` of its JWS header the validation vouches for, see
      `ValidatedCredential.issuerChain`, instead of no VC-JWT at all.
      `ValidatedCredential.VcJwt` holds the VC-JWT as received, `signed`, instead of only its payload, which
      `credential` still returns
    - Fix: `trusted_authorities` of type `aki` match an mdoc whose `x5chain` is in the protected header of its
      `IssuerAuth`, in the wallet's matching and in the verifier's check (`DCQLQueryAdapter`), instead of only one in
      the unprotected header: "An mdoc reader should support the presence of the x5chain element in the protected
      header" (ISO/IEC DIS 18013-5:2026, 12.3.4). The chain is read as signature validation reads it, from either
      header, and not at all if both headers carry different chains
    - Fix: In the verifier's check (`DCQLQueryAdapter`), `trusted_authorities` of type `aki` match only the
      certificates the validation vouches for, the new `ValidatedCredential.issuerChain`: the path of the transported
      chain the issuer trust check authenticated, i.e. the signing certificate alone if it is listed itself, instead
      of every transported certificate, which anyone can add to the unsigned `x5chain` of an mdoc. Under
      `TrustPolicy.IntegrityOnly`, the whole transported chain
    - Fix: `DCQLQuery.toIso180137AnnexCDeviceRequest()` fails for what an ISO `DeviceRequest` can not express, instead
      of requesting more or other than the query: `credential_sets` that are all optional, a credential set with an
      option contained in another one, which ISO can not satisfy, as "Exactly one DocumentSet has to be satisfied",
      `trusted_authorities` of another type than `aki`, and expected claim `values` of a claims query that counts.
      `credential_sets` are use cases (ISO/IEC DIS 18013-5:2026, 10.2.5) with the new `DeviceRequest.forUseCases`, in
      version 1.1, unless they only require every credential query; credential queries no set requests are left out.
      `multiple` is `uniqueDocSetRequired = !multiple`, which is always set, and `trusted_authorities` of type `aki` are
      the `issuerIdentifiers` (ibid., 10.2.4). `claim_sets` are requested as alternative data elements (ISO/IEC DIS
      18013-5:2026, 10.2.4) with the new `ItemsRequest.ofCombinations`: the data elements all options share and the
      first option are requested, the data element of the first option with the other options as its alternatives, e.g.
      `age_over_18` with the alternative `birth_date`. An option contained in every other one is requested alone, as the
      verifier accepts it, e.g. the required claims of claims requested if available, as ISO can not mark a data element
      as optional. A first option with several data elements apart from the shared ones fails if another option has
      any, e.g. `[given_name, family_name]` and `[full_name]`, as ISO replaces each requested data element on its own
      (ibid., 10.2.8 step 1d), so that a response could keep `given_name` and replace only `family_name`, which is none
      of the options. Alternative data elements are retained like the data element they are alternatives to, so claims
      queries retaining them differently fail. A data element queried twice is requested once, retained if any of its
      claims queries retains it. Only the claims queries of the `claim_sets` options the `DocRequest` can be answered
      with count for `intent_to_retain` and expected `values`, as the others request nothing (OpenID4VP 1.0, 6.4.1):
      not those no option references, nor, if only the option every other one contains is requested, those of the
      others. `DcApiVerifier.createAuthnRequest` converts the request for ISO/IEC 18013-7 Annex C
      before creating any request, so a query that can not be converted creates no nonce, ephemeral key, or stored
      request for any exchange protocol
    - BREAKING: `DCQLClaimsPathPointer.query` returns a `List<DCQLSelectedClaim>`, each selected claim with its
      `value` and its concrete `path`, a `DCQLClaimsPathPointer` of names and indices (OpenID4VP 1.0, 7.1), instead of
      a JSONPath `NodeList`. `DCQLClaimsQueryResult.JsonResult.nodeList` is replaced by `selectedClaims`, and
      `DCQLClaimsPathPointerSegment.query` is removed, as processing a claims path pointer needs the whole selection
    - BREAKING: `HolderDCQLQueryMatchingResult` holds the `dcqlQuery` it matches, a new constructor parameter, which
      `HolderAgent` sets. Deprecate `toDefaultSubmission(dcqlQuery)` in favor of `toDefaultSubmission()`
    - Add `HolderDCQLQueryMatchingResult.credentialSets`, the credential sets of its DCQL query with whether the
      holder can satisfy each option, for wallets to let the End-User choose options and optional sets
      (OpenID4VP 1.0, 6.4.2, 6.4.3), and `toSubmission(selection)`, the submission of the option chosen for each set
      in `selection`, a map of these sets to their options, which may leave out an optional set.
      `toDefaultSubmission` is the selection of the first satisfiable option of each required set, as before
- ISO mdoc:
    - BREAKING: Data elements to present are `MdocClaimReference`s (name space and data element identifier,
      ISO/IEC 18013-5:2021, 8.3.2.1.2.1) instead of JSONPath `NormalizedJsonPath`s of two names, in
      `IsoPresentationParameters.claims` and `IsoMdocZkBackend.generate(requestedClaims)`
    - BREAKING: Remove `NormalizedJsonPath.toIsoNamespaceAttribute()`. A requested claim can no longer have another
      shape than a name space and a data element identifier, so none is ignored with a warning any more
    - BREAKING: `RequestOptionsCredential` with the representation `ISO_MDOC` reads its `attributePaths` and
      `optionalAttributePaths` once, as `requestedMdocClaims` and `requestedOptionalMdocClaims`
      (`MdocClaimReference`s): a pointer holds a data element identifier in the `isoNamespace` of the credential
      scheme, or a name space and a data element identifier (ISO/IEC 18013-5:2021, 8.3.2.1.2.1). Any other pointer,
      e.g. one with three names or an index, fails constructing the `RequestOptionsCredential`. `toDocRequest()` no
      longer ignores pointers with three or more names, and the DCQL query of `CredentialPresentationRequestBuilder`
      no longer puts a data element identifier into the name space `mdoc` when the credential scheme has no
      `isoNamespace`. Remove `DCQLClaimsPathPointer.toIsoMdocClaimPath(scheme)` and
      `DCQLClaimsPathPointer.toSingleItemsRequest()`
    - `RequestOptionsCredential.toDocRequest()` fails for another representation than `ISO_MDOC`. A data element
      requested twice, e.g. once with and once without its name space, is requested once. It still requests only the
      data elements of `attributePaths`, as a `DocRequest` marks no data element as optional (ISO/IEC 18013-5:2021,
      8.3.2.1.2.1)
    - BREAKING: The mdoc request classes reject what the CDDL of ISO/IEC DIS 18013-5:2026, 10.2 does not allow, also
      when decoding: a `DeviceRequest` without `docRequests`, with an empty `readerAuthAll`, with `deviceRequestInfo`
      or `readerAuthAll` in a version below 1.1, or with a use case referencing a document request that does not
      exist; an `ItemsRequest` without name spaces, or with alternatives for a data element it does not request; an
      `ItemsRequestList` without data elements; empty `alternativeDataElements` or `issuerIdentifiers` of
      `DocRequestInfo`; an `AlternativeDataElementsSet` without alternative sets or with an empty one; empty
      `useCases` of `DeviceRequestInfo`; a `UseCase` without document sets, with an empty one, or with empty
      `purposeHints`. Add `IsoConstants.VERSION_1_0` and `VERSION_1_1`, and the purposes of
      `UseCase.PURPOSE_CONTROLLER_ISO` (`PURPOSE_IDENTITY_VERIFICATION`, `PURPOSE_DRIVING_PRIVILEGE_VERIFICATION`,
      `PURPOSE_AGE_VERIFICATION`)
    - The holder answers alternative data elements and issuer identifiers of an ISO `DocRequest` (ISO/IEC DIS
      18013-5:2026, 10.2.4): it discloses each requested data element, or, if the credential lacks it, the first of
      its alternative element sets the credential has, each data element once, but leaves out requested data elements
      that an alternative element set replacing another one makes unnecessary, e.g. `given_name` if `full_name`
      replaces a missing `family_name` and `given_name` too, and matches only credentials with a
      certificate in the `x5chain` of their `IssuerAuth` whose authority key identifier is one of the
      `issuerIdentifiers`. `DocRequestMatch.disclosedItems` are the data elements to disclose
    - BREAKING: The holder follows the use cases of an ISO `DeviceRequest` (ISO/IEC DIS 18013-5:2026, 10.2.5):
      `HolderIsoDeviceRetrievalQueryMatchingResult` holds the `deviceRequest` it matches, a new constructor parameter,
      which `HolderAgent` sets, and gains `useCases` with their purpose hints and whether the holder can satisfy each
      document set, and `toSubmission(selection)` for the document set the End-User chooses for each use case to
      present, a map of these use cases to their document sets. `toDefaultSubmission()` presents the first satisfiable
      document sets of the mandatory use cases, or, without one, of the first satisfiable use case, and every matching
      credential of a `DocRequest` whose `uniqueDocSetRequired` is `false`. A submission, also one the wallet builds,
      has to satisfy exactly one document set of each use case it satisfies, as "Exactly one DocumentSet has to be
      satisfied", and the default submission takes a later choice to avoid satisfying several. It may disclose, for each
      requested data element, the element or one of its alternative element sets, e.g. a later one, instead of exactly
      those the holder selects itself, but nothing else
    - BREAKING: `AuthenticatedReader` gains `deviceRequestInfoAuthenticated`: whether a `readerAuthAll` signature,
      the only one whose payload contains the `deviceRequestInfo` (ISO/IEC DIS 18013-5:2026, 12.5.4), covers it.
      `RelyingPartyValidator` fails `requestData` of a device request with a `deviceRequestInfo`, e.g. use cases, that
      only the `readerAuth` of its document requests authenticates, like one with unauthenticated document requests
    - The WRPRC check of an ISO `DocRequest` also requires the data elements of its alternative element sets to be
      registered, as the mdoc may return any of them instead of the requested data element (ISO/IEC DIS
      18013-5:2026, 10.2.4)
    - BREAKING: Fix: `DocRequestInfo.docResponseEncryption` is a `ByteStringWrapper<EncryptionParameters>`, encoded as
      `EncryptionParametersBytes`, a tag-24 byte string (ISO/IEC DIS 18013-5:2026, 10.2.4), instead of a map
    - Add the rules of an ISO `DeviceRequest` to `openid-data-classes`, like those of a `DCQLQuery`, over the new
      `IsoMdocCredential` (docType, issuer-signed items by `ElementReference`, authority key identifiers):
      `DeviceRequest.findDocRequestMatches` (a `DeviceRequestMatchingResult` of one `KmmResult<DocRequestMatch>` per
      credential and document request, failures included), `requestedUseCases`, `checkUseCaseRequirements`,
      `checkAcceptedDocuments`, and `ItemsRequest.match`, `checkDisclosure`, `isAnsweredBy`. Document requests are
      identified by `DocRequestId`, their position in `docRequests`; `DocRequestSubmissionOption` is a credential
      chosen for one, with the data elements to disclose, serialized as `[namespace, dataElementIdentifier]` arrays
      with the new `ElementReference.ArraySerializer`
    - BREAKING: The holder matches an ISO `DeviceRequest` by `DocRequestId`, like a DCQL query by credential query
      identifier: `HolderIsoDeviceRetrievalQueryMatchingResult(deviceRequestMatchingResult, credentials,
      deviceRequest)` holds the `DeviceRequestMatchingResult` of the new `DeviceRequestAdapter.select`, which keeps a
      failure for each credential that does not match, e.g. one that is not an ISO mdoc, instead of
      `queryMatchingResult`, and `docRequestMatches`, a map of `DocRequestSubmissionOption`s by `DocRequestId`, instead
      of the positional `documentMatches`. `HolderDocumentSet.docRequestIds` replaces `docRequestIndices`. Remove
      `IsoDeviceRetrievalQueryMatchingResult`, `IsoDeviceRetrievalCredentialMatch` and `IsoDeviceRetrievalClaimMatch`:
      the data elements to disclose and their values are the `ElementReference`s and `IssuerSignedItem`s of
      `DocRequestMatch.disclosedItems`
    - BREAKING: The holder submits an ISO Device Retrieval presentation by `DocRequestId`, like a DCQL presentation by
      credential query identifier: `HolderIsoDeviceRetrievalQueryMatchingResult.toSubmission` and
      `toDefaultSubmission` return a `Map<DocRequestId, List<DocRequestSubmissionOption<Credential>>>`, which
      `CredentialPresentation.IsoDeviceRetrievalPresentation.docRequestSubmissions` and
      `CredentialPresentationRequest.IsoDeviceRetrieval.toCredentialPresentation(docRequestSubmissions)` take instead
      of `submissions`, a flat list of `DeviceRequestCredentialDisclosure`s, which is removed. Its JSON is an object
      of the document request positions, each with its options, their data elements as
      `[namespace, dataElementIdentifier]` arrays. `DeviceRequestAdapter.createPresentationParameters` checks the
      submission, now also rejecting a document request submitted without a credential. Remove
      `MdocClaimReference.ArraySerializer`, see `ElementReference.ArraySerializer`
    - BREAKING: ISO Device Retrieval matching and submission follow DCQL; migrate the released ISO types:
        - `IsoDeviceRetrievalQueryMatchingResult.documentMatches` is
          `DeviceRequestMatchingResult.docRequestMatchingResults`, or `docRequestMatches` for the matches only
        - `IsoDeviceRetrievalCredentialMatch(credentialIndex, requestedClaims)` is a `Pair<UInt, DocRequestMatch>` of
          the index of the credential and its match in `DeviceRequestMatchingResult.docRequestMatches`
        - `IsoDeviceRetrievalClaimMatch(namespace, claimName, claimValue)` is an `ElementReference` and its
          `IssuerSignedItem` in `DocRequestMatch.disclosedItems`
        - `HolderIsoDeviceRetrievalQueryMatchingResult.queryMatchingResult` and `documentMatches` are
          `deviceRequestMatchingResult` and `docRequestMatches`, its first constructor parameter is
          `deviceRequestMatchingResult`
        - `DeviceRequestCredentialDisclosure(docRequestIndex, credential, disclosedAttributes)` is a
          `DocRequestSubmissionOption(credential, disclosedElements)` under `DocRequestId(docRequestIndex)` in a map
        - `HolderDocumentSet.docRequestIndices` is `docRequestIds`
        - `CredentialPresentation.IsoDeviceRetrievalPresentation.submissions` is `docRequestSubmissions`
- OpenID for Verifiable Presentations verifier
    - An ISO mdoc request whose WRPRCs have different subjects keeps its WRPRCs: each is validated and reported, and
      returned in `untrustedRegistrations`. A WRPRC that does not link to the WRPAC fails its own `linkage`, no
      longer `registration`. WRPRCs that all link, but have different subjects, still fail `registration`, now
      reported as having different subjects rather than identifying different relying parties, as one relying party
      can be registered with several identifiers (ETSI TS 119 475 V1.2.1, B.2.2). The shared subject stands in for
      the association of the WRPAC of an intermediary to one relying party (CIR (EU) 2025/848, Annex I, point 16, as
      amended by CIR (EU) 2026/1730), which ETSI TS 119 411-8 V1.1.1 defines no field for
    - Fix: `OpenId4VpRequestOptions` rejects `verifier_info` whose `credential_ids` are empty or reference no credential
      query, as they are, if present, "A non-empty array of strings each referencing a Credential requested by the
      Verifier" (OpenID4VP 1.0, 5.1). The wallet's `AuthorizationRequestValidator` rejects such requests with
      `invalid_request`
    - Fix: `DcApiVerifier` accepts an ISO/IEC 18013-7 Annex C response only if every document request is answered by
      its own accepted document that returns each requested data element issuer-signed, instead of by any accepted
      document of the requested docType: the mdoc may withhold requested data elements (ISO/IEC 18013-5:2021,
      8.3.2.1.2.2), but VC-K requests only those it requires. Documents are assigned to requests regardless of their
      order, so two requests of one docType need two documents
    - `DcApiVerifier` signs `readerAuthAll` over an ISO/IEC 18013-7 Annex C request with a `deviceRequestInfo`, e.g.
      use cases, the only signature that covers it (ISO/IEC DIS 18013-5:2026, 12.5.4), so that wallets accept the use
      cases as authenticated, and keeps the `readerAuth` of every document request for mdocs of ISO/IEC 18013-5:2021
    - Add `DcApiRequestOptions` for `DcApiVerifier.createAuthnRequest`, with a typed `RequestedPresentation` or a raw
      DCQL query or ISO `DeviceRequest` (`DcApiPresentationRequest`), built for each offered exchange protocol only:
      a typed request is its DCQL query for OpenID4VP, and its `RequestedPresentation.toDeviceRequest()` for ISO/IEC
      18013-7 Annex C, with the purpose hints of its credential sets. `responseMode` is `dc_api.jwt` by default (HAIP
      1.0, 5.2). Deprecate `DcApiVerifier.createAuthnRequest(OpenId4VpRequestOptions, …)`, which converts its options
      with the new `DcApiRequestOptions.from`. That fails for a `responseUrl`, a `responseType` other than `vp_token`,
      and `verifierInfo` other than a `registration_cert`, which the DC API does not support (OpenID4VP 1.0, A.2), and
      moves the WRPRC of `euWrprc` and `verifierInfo` into `registrationCertificate`. `populateClientId` is ignored, as
      only signed requests have a `client_id`. A raw ISO `DeviceRequest` offered over OpenID4VP fails, instead of
      sending an OpenID4VP request without a query
    - Add `OpenId4VpRequestOptions.registrationCertificate`, a `RelyingPartyRegistrationCertificate` with the JWT and
      the CWT of the relying party's WRPRC (ETSI TS 119 475 V1.2.1, GEN-5.2.1-01), given in one place: the JWT is sent
      in a `verifier_info` element of the format `registration_cert`, base64url-encoded (ETSI TS 119 472-2 V1.3.1,
      OIDFVP-HAIP-COMMON-REQ-RO-15, RO-16), the CWT in the `euWrprc` of every document request of ISO/IEC 18013-7
      Annex C. Requesting over a protocol without its encoding fails, as does a `registration_cert` in `verifierInfo`
      or a CWT in `euWrprc` next to it. Deprecate `OpenId4VpRequestOptions.euWrprc` in favor of it, and
      `OpenId4VpRequestOptions.verifierInfo`, as VC-K supports no other attestation in `verifier_info`
    - BREAKING: `DcApiVerifier.createAuthnRequest` fails for `transactionData` offered over ISO/IEC 18013-7 Annex C,
      whose `DeviceRequest` carries none, so that its response could not authorize the transaction (OpenID4VP 1.0,
      5.1), before creating any request, instead of sending the Annex C request without it
    - `DcApiVerifier` checks an Annex C response against the extended request (ISO/IEC DIS 18013-5:2026, 10.2.4,
      10.2.5) with the new `DeviceRequestAdapter.checkAcceptedDocuments` in `vck`, the counterpart of
      `DCQLQueryAdapter.checkAcceptedSubmissions`: the accepted documents answer document requests that satisfy the use
      cases, exactly one document set of each satisfied one, every mandatory one and at least one, and each accepted
      document answers its own one of these document requests, so that a response satisfying several document sets of
      one use case, or with a document that answers none of them, fails (ISO/IEC DIS 18013-5:2026, 10.2.8 step 4); a
      document answers a document request with each requested data element or all data elements of one of its
      alternative element sets, and, with `issuerIdentifiers`, only if a certificate of its
      `ValidatedCredential.issuerChain` has one of them as its authority key identifier. It adapts the accepted
      `ValidatedPresentation.MdocDocument`s to `IsoMdocCredential`s and delegates to
      `DeviceRequest.checkAcceptedDocuments` in `openid-data-classes`
    - Fix: `OpenId4VpRequestOptions` accepts transaction data whose `credential_ids` reference only some of the
      credential queries, e.g. not an optional one, as each of them only has to reference a requested credential
      "that can be used to authorize this transaction" (OpenID4VP 1.0, 5.1). It still rejects `credential_ids` that
      reference no credential query, and rejects empty `credential_ids` of any transaction data, a "Non-empty array"
      (ibid.)
    - Fix: Signed request objects carry the client identifier, with its prefix, as `iss` for every client identifier
      prefix, as in the example of OpenID4VP 1.0, 5, instead of `https://self-issued.me/v2`, the value of `aud`.
      Wallets ignore `iss` (ibid.). Deprecate `ClientIdScheme.issuerUri`, now always `null`, and the constructor
      `ClientIdScheme.PreRegistered(clientId, redirectUri, issuerUri)`, which ignores `issuerUri`
    - Fix: `client_metadata` no longer carries `redirect_uris` for the `redirect_uri` prefix, a parameter that wallets
      ignore, as it is none of those OpenID4VP 1.0, 5.1 allows there
- Trusted relying parties:
    - WRPRC authorization exempts, besides `vct`, every root claim of an SD-JWT VC that must not be selectively
      disclosed, with its sub-claims: `iss`, `nbf`, `exp`, `cnf`, `vct#integrity`, `aka_vcts`, and `status`
      (draft-ietf-oauth-sd-jwt-vc-19, 2.2.2.3), since the holder can not withhold them. A request for e.g. `["iss"]` or
      `["cnf", "jwk"]` no longer needs to be registered; `sub`, `iat`, and nested claims of these names still do
    - Fix: An SD-JWT VC that selectively discloses a claim or an array element below one of these claims, e.g. in
      `cnf` or `aka_vcts`, is rejected, as it does for these claims themselves: they must not be selectively disclosed
      "including any of their sub-claims" (draft-ietf-oauth-sd-jwt-vc-19, 2.2.2.3)
    - BREAKING: `JsonClaimReference` is a `data class` instead of a `@JvmInline value class`, so it can be passed as
      `vararg` and its constructors can be called from Java; its JSON form is unchanged. Add the constructors
      `JsonClaimReference(name, vararg names)` for a path of names and `MdocClaimReference(scheme, claimName)` for a
      data element in the `isoNamespace` of an `IsoMdocCredentialScheme`
- OpenID4VP:
    - BREAKING: Match DCQL claims paths for W3C VCs (`jwt_vc_json`) on the root of the VC, as OpenID4VP 1.0, B.1.2
      requires, e.g. `["credentialSubject", "given_name"]`, instead of on the credential subject, so VC-K wallets and
      verifiers interoperate with others. `CredentialToJsonConverter.toJsonElement` returns the VC itself for
      `StoreEntry.Vc` and `VerifiableCredentialJws`, without the flattened subject claims, the `vc` array, and the
      scheme identifier as `type`. VC-JWT queries with claims of VC-K 9.x verifiers (e.g. `["given_name"]`) no longer
      match, queries without claims are not affected
    - `RequestOptionsCredential.toRequestedCredential()` prefixes `credentialSubject` to the `attributePaths` and
      `optionalAttributePaths` of a VC-JWT `RequestOptionsCredential`, unless they already start with it, so callers
      keep naming claims about the subject as for the other representations; `RequestedCredential.VcJwt` takes paths
      from the root of the VC
    - Add typed requests: `RequestedCredential.SdJwt`, `VcJwt`, and `Mdoc`, each with a `ClaimSelection`
      (`All` with required claims and claims requested `ifAvailable`, or `Alternatives` with `common` claims and
      options in the order of preference), and `RequestedPresentation` with `RequestedCredentialSet`s (`oneOf`,
      `optional`, `RequestedPresentation.allOf`). `CredentialPresentationRequestBuilder` builds them into the DCQL
      `claims`, `claim_sets`, and `credential_sets` (OpenID4VP 1.0, 6.1 to 6.4). The claims requested `ifAvailable`
      are one bundle: if the holder's credential lacks one of them, none of them is presented
    - Typed requests convert directly to an ISO `DeviceRequest` with the new `RequestedPresentation.toDeviceRequest()`,
      which `CredentialPresentationRequestBuilder.toIsoDeviceRetrievalRequest()` uses: alternative and optional
      credential sets are use cases (ISO/IEC DIS 18013-5:2026, 10.2.5), with the new
      `RequestedCredentialSet.purposeHints`, which OpenID4VP can not express; a set with an option contained in another
      one fails, as ISO can not satisfy it. `RequestedCredential.Mdoc.toDocRequest()` requests
      `ClaimSelection.Alternatives` as alternative data elements (ibid., 10.2.4) with `ItemsRequest.ofCombinations`, as
      `DCQLQuery.toIso180137AnnexCDeviceRequest()` does
    - Add `multiple` and `trustedAuthorities` to `RequestedCredential`: the DCQL `multiple`, and the certificates of
      the authorities that certify accepted issuers, requested by their subject key identifiers (RFC 5280, 4.2.1.2) as
      `trusted_authorities` of type `aki` (OpenID4VP 1.0, 6.1, 6.1.1). `RequestedCredential.Mdoc.toDocRequest()` sets
      `uniqueDocSetRequired = !multiple`, always, and the same key identifiers as `issuerIdentifiers` (ISO/IEC DIS
      18013-5:2026, 10.2.4). A trusted authority without a subject key identifier fails constructing the request. Add
      `X509Certificate.subjectKeyIdentifier`
    - BREAKING: `CredentialPresentationRequestBuilder` holds a `RequestedPresentation` instead of
      `credentials: Collection<RequestOptionsCredential>`. It takes `RequestedCredential`s as vararg or collection,
      and `RequestOptionsCredential`s as vararg or with `fromRequestOptions(collection)`, converted with the new
      `RequestOptionsCredential.toRequestedCredential()`. `toDCQLRequest()` returns a non-null `DCQLRequest`. It is a
      plain class instead of a data class, without `equals`, `copy`, and `componentN`
    - BREAKING: `optionalAttributePaths` of a `RequestOptionsCredential` are requested only if the holder's credential
      contains them, as the claim combinations `[required + optional]` and `[required]` in `claim_sets`, instead of
      being required too. They are one bundle: if the holder's credential lacks one optional path, none of them is
      presented. A credential scheme without the type identifier of the requested representation fails
      building the request, instead of its Credential Query being dropped. `toIsoDeviceRetrievalRequest()` and
      `RequestOptionsCredential.toDocRequest()` request only the required data elements, as an ISO `ItemsRequest`
      marks none as optional, and fail for an mdoc without any, which an `ItemsRequest` requires (ISO/IEC
      18013-5:2021, 8.3.2.1.2.1), and `toIsoDeviceRetrievalRequest()` also for other credentials than mdocs.
      `RequestOptionsCredential.toDocRequest()` accepts any credential scheme
      with an `isoDocType`, as the DCQL query does, not only an `IsoMdocCredentialScheme`
    - Deprecate `RequestOptionsCredential`, `RequestedAttributePaths`, the `CredentialPresentationRequestBuilder`
      constructor taking `RequestOptionsCredential`s, and `CredentialPresentationRequestBuilder.fromRequestOptions`.
      Migrate by requesting a `RequestedCredential` of the representation: name VC-JWT claims from the root of the VC,
      e.g. `JsonClaimReference("credentialSubject", "given_name")` for the attribute path `["given_name"]`, mdoc data
      elements as `MdocClaimReference(scheme, "given_name")`, and `optionalAttributePaths` as
      `ClaimSelection.All(required, ifAvailable)`; `RequestOptionsCredential.toRequestedCredential()` converts as a
      first step
    - BREAKING: Remove the unused typealias `RequestedAttributes`
    - The required claims of a VC-JWT type (`CredentialScheme.requiredClaims`) are qualified with `credentialSubject`
      too, see `vcJwtQualifiedClaimDescriptions`, unless the new `VcJwtCredentialScheme.vcJwtClaimPathsAreQualified`
      is true. Schemes derived from type metadata (`ExtractedVcJwtCredentialScheme`) set it, so their claim paths
      start at the root of the VC and may name e.g. `["issuer"]`
    - Present a VC-JWT as a whole also if the DCQL query requests claims of it, since its claims are not selectively
      disclosable (OpenID4VP 1.0, 6.4.1), instead of failing with "Credential type only allows disclosure of all
      attributes". `DCQLCredentialQuery.match` reports such a credential that satisfies the requested claims as
      `AllClaimsMatchingResult` instead of `ClaimsQueryResults`, so a wallet asking for consent shows that every claim
      is disclosed
    - Add `VcDataModelConstants.CREDENTIAL_SUBJECT`
    - BREAKING: `CredentialPresentation.DCQLPresentation.credentialQuerySubmissions` and
      `IsoDeviceRetrievalPresentation.docRequestSubmissions` are no longer nullable, so a presentation always carries
      the holder's choice, and the holder no longer derives a default submission while creating the response. Build
      one with the new `CredentialMatchingResult.toDefaultCredentialPresentation()`, which fails if no stored
      credential satisfies the request. Deprecate `CredentialPresentationRequest.toCredentialPresentation()` without
      submissions (level `ERROR`); `IsoDeviceRetrieval.toCredentialPresentation(docRequestSubmissions)` has no default
    - `Holder.createDefaultPresentation` builds its submission with `toDefaultCredentialPresentation`, as do
      `OpenId4VpHolder.createAuthnResponse` and `finalizeAuthorizationResponse` without a `credentialPresentation`,
      from `getMatchingCredentials`. `DcApiHolder.finalizeAuthorizationResponse` (also through `OpenId4VpKtorHolder`)
      builds it from its own `getMatchingCredentials` and passes it on, so only from the credentials in
      `credentialIds`, which the default ignored before, and does so for an ISO/IEC 18013-7 Annex C request too,
      which required a presentation before. A request without matching credentials is answered with `access_denied`
      (OpenID4VP 1.0, 8.5), one without a DCQL query with `invalid_request`, instead of a response without `vp_token`
    - `DcApiHolder.getMatchingCredentials` restricts the matches to the credentials the platform selected
      (`credentialIds`) with the new `filterCredentials(predicate)` of `CredentialMatchingResult`,
      `HolderDCQLQueryMatchingResult` and `HolderIsoDeviceRetrievalQueryMatchingResult`, which keeps each match with
      its credential. Deprecate `SubjectCredentialStore.StoreEntry.getDcApiId()`, use `calcDcApiId()` of `vck-openid`
    - BREAKING: Only `DcApiHolder` restricts the matches to the credentials the platform selected:
      `OpenId4VpHolder.getMatchingCredentials` and `finalizeAuthorizationResponse` without a `credentialPresentation`
      (also through `OpenId4VpKtorHolder` with an `AuthorizationResponsePreparationState`), and
      `Iso180137AnnexCHolder.getMatchingCredentials`, match all stored credentials, also for a DC API request.
      Deprecate `Holder.matchPresentationRequestAgainstCredentialStore` with `filterByIds`, which still filters but
      has no default for it any more, so a call without it is one of the new overload, which implementations of
      `Holder` have to implement. Filter in `DcApiHolder.getMatchingCredentials`, or with the overload without it
      and `filterCredentials`. Remove `filterByIds` from `HolderAgent.matchDeviceRetrievalAgainstCredentialStore`
- OpenID4VCI:
    - BREAKING: Advertise the claims of a `jwt_vc_json` credential configuration as paths into the VC (OpenID4VCI
      1.0, C), e.g. `["credentialSubject", "given_name"]` instead of `["given_name"]`, see
      `toPlainJwtSupportedCredentialFormat`
    - `CredentialAuthorizationServiceStrategy.validateAuthorizationDetails` rejects authorization details with
      `invalid_authorization_details` if any of them is invalid, as RFC 9396 requires, not only if all of them are
- OpenID for Verifiable Credential Issuance client:
    - For `OpenId4VciProtocolClient` switch position of constructor arguments `vciClient` and `oauth2Client` which is
      renamed to `oauth2ProtocolClient` deprecating the old constructor
    - In `OpenId4VciProtocolClient` hide the instances of the internal classes it uses, `oauth2Client` being an
      `OAuth2ProtocolClient` and `vciClient` being an `OpenId4VciClient`
    - In the constructor for `OpenId4VciClient` remove the parameter `clientId`, which moves to `JwtProofCreator`
    - Several methods in `OpenId4VciClient` lose the parameter `clientId`, as it moves to `JwtProofCreator`
    - Constructor of `JwtProofCreator` needs a `clientId` to generate the proof JWT correctly
    - In `OpenId4VciClient` move method `selectSupportedCredentialFormat` into the companion object

- Holder keys:
    - Add `HolderKeyResolver` for resolving a credential's key, `HolderKeyResolver.single` for one-key holders, and
      `StoreEntry.holderKey()` / `isHolderBound()` for identifying credential key binding. Keys come from an SD-JWT VC's
      `cnf`, an mdoc's `deviceKey`, or a VC-JWT's `did:key` in `sub`.
    - BREAKING: A VC-JWT is holder-bound only through a `did:key` in `sub` (VCDM 1.1 defines `sub` as the subject's
      identifier), in `CredentialValidator` and DCQL matching. Stored VC-JWTs with another `sub`, e.g. a JWK
      thumbprint, no longer match holder-bound queries.
    - `HolderAgent` and `VerifiablePresentationFactory` sign with the key each credential is bound to. Add
      `holderKeyResolver` constructors; deprecate `Holder.keyMaterial`, the single-key `HolderAgent` constructor, and
      the fixed-key `VerifiablePresentationFactory` constructor. Presenting fails without a credential's key, or for a
      VC-JWT presentation of credentials bound to different keys.
    - Deprecate the constructors of `DcApiHolder`, `Iso180137AnnexCHolder` and `OpenId4VpKtorHolder` taking
      `keyMaterial`, which at most created their default holder; pass the holder instead.
    - Add `HolderAgent.storeCredentialBoundTo` and `prepareCredentialStorageBoundTo` with the keys a credential has to
      be bound to, e.g. its request's proof keys; deprecate `storeCredentialWithReport` and `prepareCredentialStorage`,
      which fail for a holder with a `HolderKeyResolver`. `PreparedCredentialStorage.holderKey` is public.
    - Deprecate `Holder.storeCredential`, which expects the key of a holder with one key: use
      `HolderAgent.storeCredentialBoundTo` with the expected holder keys.
    - BREAKING: Add `HolderBindingPolicy.RequireNoKey`, which accepts only credentials without holder binding, so
      exhaustive `when` expressions over `HolderBindingPolicy` need a new branch. `HolderAgent` stores credentials
      under it, e.g. from issuers that require no binding.
- Holder:
    - BREAKING: In `HolderAgent` remove the constructor parameter `orderingValidator` as ordering of credentials for
      default submissions for presentations relies on the timeliness validity and age from now on.
- OpenID4VP holder binding:
    - An SD-JWT VC without `cnf` is presented without KB-JWT; one with `cnf` needs a KB-JWT with its holder key.
    - BREAKING: Wallets reject transaction data naming a DCQL query without holder binding, and
      `OpenId4VpRequestOptions` refuses to create such requests (OpenID4VP 1.0, B.3.3).
- OpenID4VCI proofs:
    - Proof creators get a key per request, and `ProofCreator.createProof` returns the proof with the keys it proves
      (`CreatedProof.keys`, empty if unknown); received credentials have to be bound to their request's proof keys.
      From issuers that require no binding, only credentials without holder key can be stored. Add
      `KeyAttestationInput.keys`; deprecate `CredentialValidationContext.expectedHolderKey` for `expectedHolderKeys`.
      As a constructor property, it gets no deprecation warning where it is passed to the constructor or to `copy`:
      move to `expectedHolderKeys` before it is removed. New fields change `copy` and `componentN` of
      `CredentialValidationContext`, `ReceivedCredential.Decoded`,
      `OpenId4VciClient.CredentialRequest.Plain` / `.Encrypted`, and `KeyAttestationInput`.
    - BREAKING: A key attestation has to attest exactly the proof key supplied to its request; 9.0.0 only required the
      first of its `attested_keys` to be the signing key, so a loader attesting several keys now fails.
    - BREAKING: A holder with a `HolderKeyResolver` fails preparing a credential, and with it its batch, if the proof
      key of its request is unknown, e.g. with `AttestationProofCreator` without key supplier or a `ProofCreator`
      implementing only `invoke`.
    - BREAKING: Issuance fails if the issuer lists `cryptographic_binding_methods_supported` but no proof can be
      created, also if it lists no `proof_types_supported` (OpenID4VCI 1.0, 12.2.4).
    - BREAKING: Proofs and key attestations use only an algorithm of `proof_signing_alg_values_supported`
      (OpenID4VCI 1.0, F.1, F.3), also those of custom `ProofCreator`s; creation fails if the issuer lists none. The
      attested key of an `attestation` proof may use any algorithm. Add `ProofKeyRequest.supportedSigningAlgorithms`,
      as `SignatureAlgorithm`s, see `CredentialRequestProofSupported.supportedSigningAlgorithmsParsed`.
- Credential issuer:
    - Reject requests with more than one proof type with `invalid_credential_request` (OpenID4VCI 1.0, 8.2).
    - Publish and enforce key storage requirements: `ProofValidator.keyAttestationRequirements` is published as
      `key_attestations_required`, and `KeyAttestationValidator.validate(requirements)` checks `key_storage` and
      `user_authentication` against it (`invalid_proof` otherwise).
    - BREAKING: `KeyAttestationChecks` has the new parameter `keyStorage`, changing `copy` and `componentN`.

Release 9.0.0:

The new validation API (`CredentialValidator`, `RelyingPartyValidator`, `IssuerMetadataValidator`) reports every check
of a credential, presentation, relying party, or credential issuer in a `ValidationReport`, decided by a configurable
`ValidationPolicy` covering trust anchors (e.g. from LoTEs), status lists, timeliness, and WRPAC/WRPRC registration, and
replaces the legacy validators. The OAuth 2.0, OpenID4VCI, and OpenID4VP clients are split into protocol clients
returning `HttpExchange`s for any HTTP stack, with the Ktor clients built on them, and servers return
`PreparedHttpResponse`s to write out unchanged. Presentation Exchange and other APIs deprecated in 8.0.0 are removed,
and many fixes align VC-K with OpenID4VP 1.0, OpenID4VCI 1.0, ETSI TS 119 475 and TS 119 602, and ISO/IEC 18013-5, so
check the entries marked BREAKING when migrating.

- Removals:
    - Remove code elements deprecated in 8.0.0: Presentation Exchange types, the module `dif-data-classes` with its
      compatibility surface, and others
- Validation (package `at.asitplus.wallet.lib.validation` in `vck`):
    - Add `CredentialValidator`, validating credentials (`CredentialValidationInput`) and presentations
      (`PresentationValidationInput` in a `PresentationContext`) under a `ValidationPolicy` (`TrustPolicy`,
      `StatusPolicy`, time leeway, `requireTimeliness`), returning a `ValidationReport`: a tree of checks
      (`CheckOutcome`: passed, failed with its cause, blocked, or not applicable) whose `decision` follows from the
      policy, next to the validated value, which is present only if the report is accepted. Trust anchors are
      configured per credential type (`CredentialTrustAnchors`, `CredentialTrustScopes`, adapters for LoTEs and
      `TrustAnchorProvider`), status with a `StatusValidator` and a `StatusListTokenResolver`, signatures with a
      `SignatureCheck`
    - Verify mdoc documents authenticated with a `deviceMac` (ISO/IEC 18013-5:2021, 9.1.3.5) with the reader's
      ephemeral private key, the new `PresentationContext.eReaderKey`, which was rejected as not supported before.
      Without that key, the device authentication of such a document is blocked. A document with both a device
      signature and a device MAC fails
    - Add `PresentationContext.forMdoc(sessionTranscript, eReaderKey)`, the context of mdoc device authentication,
      e.g. of an ISO/IEC 18013-5 proximity reader, without challenge and audience. A blank challenge or audience of a
      context is never answered, so presentations of other formats are rejected with it
    - Add `HolderAgent.storeCredentialWithReport(credential, policy, renewalInfo)`, and the parameter
      `credentialValidator` of `HolderAgent`, which validates every credential before storing it, and orders stored
      credentials in `getValidCredentialsByPriority()`, demoting only verified problems. Deprecate the constructor
      taking `validator`, `validatorVcJws`, `validatorSdJwt`, `validatorMdoc` (which no longer take effect), and
      `trustedIssuers` (adapted as anchors for every credential type)
    - Add the parameter `orderingValidator` of `HolderAgent`, `credentialValidator` by default, which orders stored
      credentials when matching them against a presentation request, e.g. with a status list token resolver that
      returns cached tokens only, so that matching and creating a presentation never wait for status lists to be
      retrieved, which they did for every stored credential, also those the request does not ask for
    - Add `OpenId4VciClient.decodeCredentialResponse(response, request, representation)`, decoding every credential
      of a (batch) response into a `ReceivedCredential`, also one that can not be decoded, and
      `ReceivedCredential.prepareCredentialStorage(holder, scheme, policy, renewalInfo)`, validating it for storage by
      the `HolderAgent`, which reports a credential that can not be decoded as rejected
    - Add `ValidationPolicy.requiredClaims` (`RequiredClaimsPolicy.Skip` by default, or `RequireMandatory`) and the
      check `CredentialChecks.requiredClaims` (`RequiredClaimsValidation`, failing with
      `MissingRequiredClaimException`): whether a credential received on its own contains every claim the metadata of
      its signed type describe as `mandatory` (draft-ietf-oauth-sd-jwt-vc-19, 5.6.3), resolved by the new
      `requiredClaimsResolver` of `CredentialValidator` (`RequiredClaimsResolver.Default` uses the credential metadata
      registries and schemes of `AttributeIndex`, and blocks the check for a type without metadata). Not applicable to
      presented credentials
    - Add `CredentialValidationResult.unacceptedCredential` and `ValidationReport.isIntactCredential()`: the
      credential whatever the decision, if only checks a policy may relax are not satisfied (issuer trust, timeliness,
      required claims, status), so that a wallet can store it after the user accepts the report
    - Add `HolderAgent.prepareCredentialStorage(credential, policy, renewalInfo)`, validating a received credential
      without storing it, e.g. as the last step of issuance, returning a `PreparedCredentialStorage` to keep while the
      user looks at the report, then `HolderAgent.storeAccepted(prepared)`, storing only an accepted credential, as
      `storeCredentialWithReport` does, or `HolderAgent.storeAfterUserConsent(prepared)`, storing also a rejected but
      intact credential. `CredentialStorageResult.storedEntry` may thus be present for a rejected report
    - Add `HolderAgent.prepareCredentialStorage(input, scheme, policy, renewalInfo)`, validating an encoded credential
      (`CredentialValidationInput`), e.g. as received from a credential issuer, and decoding it only once: the
      credential to store is the validated one, e.g. an mdoc with exactly the bytes the issuer signed. Add
      `HolderAgent.rejectUndecodable(cause, policy, renewalInfo)` for a credential that can not be decoded from its
      transfer encoding, so that it is reported, but never stored. `PreparedCredentialStorage.credential` is `null`
      for a credential prepared from its encoding that is not intact
    - Add `RelyingPartyValidator` with `RelyingPartyTrustAnchors` (WRPAC and WRPRC anchors, status list signers of
      WRPRCs, `PreRegisteredClients`, `VerifierAttesters`, and `ClientIdentifierTrust` for client identifier
      prefixes this library does not evaluate), validating the WRPAC, WRPRCs, and the client identifier prefix of a
      request in one report; `IsoMdocDcApi.validateRelyingParty(validator, policy)` in `vck-openid`. An unregistered
      request fails with an `UnregisteredRequestException`. `RelyingPartyValidator.validate(deviceRequest, sessionTranscript, policy)`
      validates the reader of a proximity presentation, e.g. over BLE or NFC (ISO/IEC 18013-5:2021, 9.1.4): of
      several `readerAuthAll` signatures, the report is about the first whose WRPAC is accepted and links to every
      WRPRC, and a request that authenticates only some of its document requests fails `requestData` with an
      `UnsupportedWrpRequestException`, while its `signature` passes
    - Add `ValidationPolicy.registration` (`RegistrationPolicy.Require` by default, or `ValidateIfPresent`): whether
      a relying party has to transport WRPRCs, so that a wallet can accept mdoc readers outside of the EUDI Wallet
      ecosystem, e.g. the wallet apps of other wallet providers, trusted through
      `RelyingPartyTrustAnchors.accessCertificates`. Without WRPRCs, `registration` is not applicable, the reader
      certificate need not carry the identifier of a WRPAC, and `ValidatedRelyingParty.identifier` is `null`
    - Add `ReaderAuthenticationVerifier.authenticate(request, transcript)`, returning an `AuthenticatedReader` with the
      chain of every `readerAuthAll` signature that verifies, and the document requests without reader
      authentication (ISO/IEC DIS 18013-5:2026, 12.5.4). Deprecate its `invoke`, which returns only the first chain.
      A `readerAuthAll` that does not verify fails as such, instead of falling back to the `readerAuth` of document
      requests
    - Add `AuthorizationRequestValidator.validate(request, policy)`, and
      `OpenId4VpHolder.startAuthorizationResponsePreparation(input, policy)` and its `DcApiHolder` overload,
      returning the report of the request next to the preparation state, also for a rejected request; also
      `OpenId4VpProtocolClient.prepareAuthorizationResponse(input, policy)`, loading a request object by reference,
      and in `OpenId4VpKtorHolder` `startAuthorizationResponsePreparation(input, policy)`, its overload for parsed
      requests, and `prepareDcApiRequest(request, policy)`.
      `AuthorizationRequestValidation.relyingParty` and `DcApiRequestValidation.relyingParty` carry the
      `RelyingPartyValidationResult` of a request with a WRPRC, or of every Annex C request, validated like a
      proximity request, whose report is `DcApiRequestValidation.validationReport`, and `RelyingPartyValidationResult.untrustedRegistrations`
      the payloads of its WRPRCs whose parsing passed, whatever the decision, to show them next to a warning instead of
      parsing them with the deprecated `WrpAuthenticationRequestValidator`.
      `OpenId4VpHolder`, `OpenId4VpKtorHolder`, and `DcApiHolder` take a `relyingPartyValidator`; deprecate
      `RelyingPartyTrust` and the constructors taking `relyingPartyTrust` (mapped by `toRelyingPartyValidator()`;
      `RelyingPartyTrust.Custom` no longer takes effect) or the unused `keyMaterial`
    - Behavior changes, also through the legacy entry points, which delegate to the new validation:
        - With `requireTimeliness` and a status policy other than `Skip`, an expired, not yet valid, revoked, or
          status-unresolvable credential rejects its presentation and can't be stored
        - With `TrustPolicy.RequireAuthorizedSigner`, missing anchors reject; with a status policy other than
          `Skip`, a missing status list token resolver rejects a credential that has a status claim
        - A `jwk` next to an `x5c` with a different key fails the signature
        - SD-JWT: `typ` `dc+sd-jwt` and `kb+jwt` are enforced, `vc+sd-jwt` is rejected; unreferenced, duplicate, or
          malformed disclosures and claim collisions fail (RFC 9901, 7.1); the KB-JWT `iat` has to be within the
          leeway
        - mdoc: storage checks item digests, the `docType` against the scheme, and the device key against the
          holder key; a missing MSO fails
        - VP-JWT: `exp` and `nbf` are checked; a VP with one rejected VC is rejected
        - Credential issuers, status list tokens, key attestations, and client attestations are trusted through an
          anchor that issued their signing certificate, possibly through intermediate certificates transported with
          it, or one that is the signing certificate, as a LoTE may list it (ETSI TS 119 602 V1.1.1, 6.6.3, H.3; ETSI
          TS 119 472-3 V1.1.1, AUTH-REQ-PROC-4.4.3-01), regardless of the certificates transported with it. An anchor
          transported as the last certificate of the chain is ignored, as is the case for
          `requireTrustedSigningCertificate`. Otherwise, a transported anchor or a
          self-signed signer fails (OpenID4VC HAIP 1.0, 4.5.1, 6.1, 6.1.1), and so does a transported certificate that
          did not issue the one before it
        - WRPRC errors are reported instead of being turned into `false`, and one clock is used for certificate
          chains; a WRPRC no longer needs `alg` ES256 or to lack `kid`, which ETSI TS 119 475 does not require
        - A signed authorization request whose signature can not be verified, as no key is established for its
          client identifier prefix and it asserts none, is rejected (OpenID4VP 1.0, 5.9.3)
        - An ISO mdoc request without any reader authentication, and an unsigned request, are reported as unsigned:
          the `signature` and `parsing` of the WRPAC are not applicable, `requestData` fails with an
          `UnsupportedWrpRequestException`, and their WRPRCs are not evaluated, while a reader authentication that does
          not verify fails the `signature`, so that a wallet can tell an unauthenticated reader from a forged one
        - A relying party reports its WRPRCs in the new named check `registration` of `RelyingPartyChecks`, required
          unless `ValidationPolicy.registration` is `ValidateIfPresent`: a missing WRPRC
          (`MissingRegistrationCertificateException`) or one that can not be parsed
          (`InvalidRegistrationCertificateException`) fails `registration` instead of `requestData`, which keeps the
          extraction of the request, e.g. its `client_id` and DCQL query, and fails for unsigned requests, whose
          `registration` is blocked
    - Deprecate the superseded validation API, to be removed in the next major release: `Validator`,
      `ValidatorVcJws`, `ValidatorSdJwt`, `ValidatorMdoc`, `VerifierAgent`, and the presentation methods of `Verifier`
      (use `CredentialValidator`); `VcJwsInputValidator`, `SdJwtInputValidator`, `MdocInputValidator` and their
      results, `CredentialTimelinessValidator`, `CredentialFreshnessSummary`, `CredentialWrapper`, and
      `ValidatiorVcJwsValidationException` (see the `timeliness` and `status` checks of the report);
      `TokenStatusResolver`, `TokenStatusResolverImpl`, `TokenStatusResolverNoop`, `toTokenStatusResolver()`,
      `TokenStatusResolver.resolve()`, `TokenStatusValidator` with its functions, and `TokenStatusValidationResult`
      (use `StatusValidator` with a `StatusListTokenResolver`, which stays); `issuerJwsVerifier`,
      `issuerCoseVerifier`, and `VerifyStatusListTokenHAIP` (use trust anchors of `CredentialValidator`);
      `WrpacValidator`, `WrprcValidator`, `WrpAuthenticationRequestValidator`, `WrpChainValidator`, their results,
      and `IsoMdocDcApi.validateWrpAuthenticationRequest()` (use `RelyingPartyValidator`)
    - BREAKING: `VcJwsTimelinessValidator`, `SdJwtTimelinessValidator`, `MdocTimelinessValidator`, and
      `MobileSecurityObjectTimelinessValidator` are objects, as they hold no state and take the time per call
      (`TimeScope`): call `VcJwsTimelinessValidator(vcJws, timeScope)` instead of
      `VcJwsTimelinessValidator()(vcJws, timeScope)`; `MdocTimelinessValidator` no longer takes a
      `MobileSecurityObjectTimelinessValidator`
    - Add `ValidationReport.namedChecks`, the checks of a report by name with the `Requirement` its policy put on each
      (`NamedCheck.satisfied` tells whether it rejects the report), recorded when the report is created, so that a
      report can be displayed as it has been decided, including the checks a relaxed policy tolerates; the decision
      rules are derived from the same lists. Check names are field names, so renaming one is a breaking change noted
      here; every check of trust carries its `TrustValidation`, `timeliness` is always the validity of the artifact
      (the time of a holder proof is `proofTime` or `popTime`), and status parts start with `status.`
    - Make `CheckOutcome.cause()` and `ValidationReport.firstRejection()` public, to display why a check did not pass
      and why a report has been rejected
    - Move the holder binding of standalone credentials into `ValidationPolicy.holderBinding` (default
      `HolderBindingPolicy.None`): `CredentialValidator.validate(input, policy, context)`,
      `CredentialValidator.rejectUndecodable(cause, policy)`, and `ValidationReport.credential(checks, policy,
      evaluatedAt)` no longer take a `HolderBindingPolicy`. In a presentation, the presentation decides the holder
      binding of its credentials; `HolderAgent.storeCredentialWithReport` and `HolderAgent.prepareCredentialStorage`
      always require the holder's key
    - `PresentationValidationResult.rejection()` takes the requirements from the report instead of a policy. Rejection
      messages name the check, e.g. "The issuerSignature check did not pass", and disclosed items by index
    - Add `CredentialToJsonConverter.toJsonElement(ValidatedCredential)`, `ValidatedCredential.credentialIdentifier`,
      and `ValidatedPresentation.credentials`, e.g. to display the claims of accepted presentations
    - `ValidatedPresentation.SdJwt.keyBinding` is the signed key binding JWT (`JwsCompactTyped<KeyBindingJws>`)
      instead of its payload, and `ValidatedPresentation.SdJwt.sdJwtSigned` is the SD-JWT as presented, with that key
      binding JWT. `VerifyPresentationResult.SuccessSdJwt.sdJwtSigned` is the latter, so it contains no key binding JWT
      the request did not require, as such a key binding JWT is not checked
    - `StatusValidation` requires mechanisms for a passed `agreement`
    - Reduce certificate trust-check allocations by reusing the BasicConstraints OID and encoding the top certificate
      once when comparing it with trust anchors.
    - Known limitations:
        - Certificate paths: trust is evaluated by walking the transported chain, without RFC 5280 path building,
          `pathLenConstraint` or `keyUsage`, and without certificate revocation (CRL, OCSP). So a chain missing an
          intermediate certificate is rejected, a directly listed self-signed signer certificate is accepted, and a
          revoked WRPAC or signer certificate is not detected
        - ZK mdoc presentations are validated like plain mdocs, their proofs are not verified
- Subject credential store:
    - BREAKING: Implementations of `SubjectCredentialStore` implement the single `storeCredential(entry: StoreEntry)`,
      persisting a ready `StoreEntry`. `HolderAgent` stores every credential through it, with its renewal info.
    - Deprecate the per-format `storeCredential(vc, ...)`, `storeCredential(vc, ..., disclosures, ...)`, and
      `storeCredential(issuerSigned, ...)` of `SubjectCredentialStore`, which now build the `StoreEntry` and call
      `storeCredential(entry)`: implementations no longer need to override them
    - Add `StoreEntry.fromPreparedCredential(prepared)`, the entry of a `PreparedCredentialStorage` built from what
      its validation verified, also for a rejected but intact credential, and `StoreEntry.Vc.fromString(...)`,
      `StoreEntry.SdJwt.fromString(...)`, and `StoreEntry.Iso.fromString(...)` (base64url as in OpenID4VCI, or
      base64), parsing a serialized credential without validating it
- Trusted relying parties:
    - Fix JSON serialization of `JsonClaimReference` as `SingleClaimReference`, e.g. in `RequestDataValidity`, which
      produced invalid JSON since `NormalizedJsonPath` became a list in JsonPath4K 4.0.0. It is now serialized as an
      object holding `normalizedJsonPath`
    - BREAKING: `JsonClaimReference` now wraps `path: DCQLClaimsPathPointer`, preserving wildcards during WRPRC
      authorization. The concrete-path constructor is retained; deprecate `normalizedJsonPath`, which cannot represent
      wildcards. Its JSON member name remains `normalizedJsonPath`
    - WRPRC authorization exempts only the root `vct` claim; nested claims named `vct` must be registered
    - `WrprcValidator` no longer drops the cause when a registration certificate can not be validated, e.g. for a
      missing or unparseable certificate chain: `WrprcValidationResult.certificateValidationResults` holds a `KmmResult`
      for each certificate. Deprecate `WrprcValidationResult.certificateValidation`, which maps such certificates to
      `null`
    - `WrprcValidator` validates each credential request on its own, so a request that can not be validated (e.g. a DCQL
      claims path with a `null` segment) no longer fails the whole validation:
      `WrprcValidationResult.requestDataValidationResults` holds a `KmmResult` for each request. Deprecate
      `WrprcValidationResult.requestDataValidation`, which maps such requests to an invalid credential type without
      attributes, `WrprcValidator.validateRequest()` in favor of `validateCredentialRequests()`, and the
      `WrprcValidationResult` constructor taking the old types
    - `WrpAuthenticationRequestValidator` tells apart why it can not extract a WRPRC, with exceptions extending
      `IllegalArgumentException`: `MissingRegistrationCertificateException` if the request contains none,
      `InvalidRegistrationCertificateException` with the parsing error as cause if it can not be parsed, and
      `UnsupportedWrpRequestException` for requests it can not validate, e.g. unsigned ones
    - `WrpAuthenticationRequestValidator` rejects requests with more than one `registration_cert` entry in
      `verifier_info`, also if only one of them can be parsed, and ISO requests that carry an `euWrprc` in only some of
      their `DocRequest`s
    - `WrpAuthenticationRequestValidator` rejects a `registration_cert` entry in `verifier_info` whose data is a JSON
      object instead of a string
    - `RelyingPartyValidator`, `IssuerMetadataValidator`, and `WrpAuthenticationRequestValidator` accept a
      `registration_cert` in `verifier_info` or `issuer_info` given as the base64url encoding of the compact JWS (ETSI
      TS 119 472-2 V1.1.1, OIDFVP-HAIP_COMMON_RO_REQ-09), which could not be parsed before, as well as the compact JWS
      itself
    - Add `WrpRegistrationCertificateValidation.tokenStatus`, which holds the status of the WRPRC from its status list,
      or why it could not be obtained, so that a revoked or suspended WRPRC can be told apart from one whose status is
      unknown
- Trust List filtering:
    - BREAKING: `LoteProfile.fromSchemeIdentifier()` returns `null` for a credential identifier without a known list,
      instead of `LoteProfile.EAA`, so that `LoTETrustAnchorProvider` no longer authorizes every Pub-EAA provider for
      arbitrary credential types. Identifiers match case-sensitively, and the mDL `docType` `org.iso.18013.5.1.mDL`
      matches exactly instead of by prefix
    - BREAKING: Remove `additionalAnchors` of `LoTETrustAnchorProvider`, which was added to the anchors of every
      credential type and every list, and so merged trust sources across types. Trust further sources for a type with a
      `CredentialTrustScope` instead
- Status lists:
    - Add `StatusListCwt.encodeForPublication()` to encode a CWT as a tagged COSE_Sign1 (CBOR tag 18), as required by
      Token Status List draft 21. Generic COSE serialization remains unchanged.
    - `StatusValidator` keeps what it verified of the last 32 status list tokens, by identity: their media type,
      signature, and decompressed list, so that validating many credentials referencing one token parses it,
      verifies its signature, and decompresses it once. Its signer, subject, and time are still checked on every
      validation. `StatusListCwt.parsedPayload` is decoded once, and an identifier list is indexed once per token
      instead of encoding every identifier for every lookup
- DCQL:
    - Claim paths preserve numeric object keys as strings and reject invalid or overflowing indices
    - `DCQLClaimsPathPointer.query` processes claims path pointers as OpenID4VP 1.0, 7.1.1 specifies: if any selected
      element is not an object for a name component, or not an array for an index or `null` component, the result is
      empty, i.e. the claim does not match, instead of continuing with the other selected elements; other options of
      `claim_sets` that do not request the claim may still match
    - Reject queries that OpenID4VP 1.0 does not allow: empty `values` of a claims query, empty `vct_values`, empty
      arrays in `type_values` or in the `options` of `credential_sets`, `options` that reference an unknown Credential
      Query and `claim_sets` that reference an unknown claims query; a claims query that points to the same claim again
      is ignored when matching
    - Match the `values` of a claims query against the JSON value of an ISO mdoc data element as OpenID4VP 1.0, 6.3
      requires, converted with `CredentialToJsonConverter`, so that a full-date or date-time matches its string, e.g.
      `"1990-01-01"` for `birth_date`, a byte string its base64url encoding, and a value of a scheme-specific type the
      JSON encoding of the serializer registered for its data element with `CborCredentialSerializer`, e.g. the integer
      code of `IsoSexEnum`, or else of its registered `JsonValueEncoder`; such elements matched no value before. Add
      `CredentialToJsonConverter.toJsonElementOrNull`, which returns null instead of the `toString()` of a value of a
      type without a known encoding. `DCQLCredentialClaimStructure.IsoMdocStructure` holds the JSON values of the data
      elements (`Map<String, Map<String, JsonElement>>` instead of `Any`), with `JsonNull` for an element without a JSON
      value, and `DCQLClaimsQueryResult.IsoMdocResult.claimValue` is that JSON value
    - `HolderDCQLQueryMatchingResult.toDefaultSubmission` selects the first option of a required credential set whose
      queries all match a credential, instead of always the first option, which produced an empty submission when no
      credential matched it; it fails if no option of a required credential set is satisfiable
    - Add request-side X.509 DCQL support for ETSI TS 119 432 Annex A.6: `CredentialFormatEnum.X509`,
      `DCQLX509CredentialQuery`, and `X509MetadataQuery` implementing `DCQLCredentialMetadataAndValidityConstraints`.
- QES approvals:
    - Bind each approval transaction to one selected DCQL credential submission, allowing separate approvals for
      distinct queries without adding approvals to unrelated identity presentations
    - Treat multiple `credential_ids` as alternatives and reject missing, empty, or unknown query references in
      OpenID4VP transaction data with `invalid_transaction_data`
    - Add optional `PresentationRequestParameters.qesApprovalTransactionData` for selecting approval data independently
      of the general SD-JWT transaction-data integrity hashes
- Credential schemes:
    - Add `IsoMdocCredentialScheme.isoQualifiedClaimDescriptions` in `vck`, the claim descriptions of a scheme with their
      paths qualified by its ISO namespace, as the ISO mdoc credential configurations of `DefaultCredentialSchemeMapper` use
    - Add `IsoMdocCredentialScheme.isoClaimPathsAreQualified` (default `false`); when `true`, preserve all claim paths
      without adding the scheme namespace. ISO schemes derived from type metadata set it to `true`: their paths must
      include their namespace, including when `vck.isoNamespace` is absent or another namespace is used
- OpenID for Verifiable Credential Issuance issuer:
    - BREAKING: `ProofValidator` takes a `KeyAttestationValidator` (in `vck`) instead of `verifyKeyAttestationSignature`
      and `statusListTokenResolver`: configure it with the anchors of the wallet providers, whose certificate in
      `x5c` has to sign key attestations (EUDI TS3, 2.2.2.2), and a status list token resolver for
      `key_storage_status`. Without anchors, key attestations are rejected, as before
    - Add `ProofValidator.validateProofs(params, policy)`, reporting every proof with its key attestation;
      `validateProofExtractSubjectPublicKeys` delegates to it. A key attestation embedded in a `jwt` proof needs an
      `exp`, and its optional `nonce` must be a server-provided `c_nonce` (OpenID4VCI 1.0, F.1, D.1), a `jwt` proof
      at most one of `kid`, `jwk`, and `x5c`; a key attestation no longer needs `user_authentication`, and may
      contain `iss` (EUDI TS3, 2.3.2)
    - Fix: `DefaultCredentialSchemeMapper` advertises the `cryptographic_binding_methods_supported` of OpenID4VCI 1.0,
      12.2.4 only: `cose_key` for ISO mdoc, which no longer advertises `jwk`, and `jwk` for SD-JWT VC and VC-JWT,
      which no longer advertise `urn:ietf:params:oauth:jwk-thumbprint`. Deprecate
      `OpenIdConstants.URN_TYPE_JWK_THUMBPRINT`, which is no binding method
- OpenID for Verifiable Credential Issuance client:
    - Add `WalletService.createCredential(metadata, credentialConfigurationId, ...)` to request exactly one credential
      by its `credential_configuration_id`
    - Add `CredentialIssuanceResult.Success.reissuingStoreEntryId`, the stored credential the new ones replace, as
      passed to `startProvisioningWithAuthRequestReturningResult` and kept in the `ProvisioningContext`
    - Add `CredentialIssuanceResult.Success.prepareCredentialStorage(holder, policy)`, validating the received
      credentials with their renewal info by `HolderAgent.prepareCredentialStorage`, for the wallet to show the reports
      and store them with `HolderAgent.storeAccepted`, or `HolderAgent.storeAfterUserConsent` after the user accepts a
      rejected report, e.g. of a credential missing claims its type requires (`ValidationPolicy.requiredClaims`). A
      credential that can not be decoded is reported as rejected instead of failing the issuance
    - BREAKING: `CredentialIssuanceResult.Success` holds the credentials `issued` for each requested credential
      configuration as `IssuedCredentials`: the `receivedCredentials` (`ReceivedCredential`), not validated yet, the
      `scheme` they have been requested as, and their renewal info `refreshToken`, instead of `credentials` and
      `refreshToken`. Deprecate `credentials`, which decodes the credentials of all configurations without validating
      them, and fails for a credential that can not be decoded, and `refreshToken`, which is the one of the first
      configuration
    - Add `OpenId4VciProtocolClient.loadIssuerMetadata(credentialIssuer, policy)` and
      `OpenId4VciKtorClient.loadIssuerMetadata(credentialIssuer, policy)`, asking for signed metadata
      (`application/jwt`) over unsigned ones (OpenID4VCI 1.0, 12.2.2), and returning `LoadedIssuerMetadata`: `Signed`
      with the `IssuerMetadataValidation` of the new constructor parameter `issuerMetadataValidator`, also if
      rejected, or `Unsigned`, which the wallet may reject, e.g. as the EUDI Wallet ecosystem requires signed metadata
    - Add `CredentialIdentifierInfo.issuer`, the `ValidatedCredentialIssuer` of signed metadata, which is now
      serializable, so that it is kept in `ProvisioningContext` during the authorization in the browser; add
      `parseCredentialMetadata(loaded: LoadedIssuerMetadata)`, setting it, and failing for rejected signed metadata
    - `loadIssuerMetadata(credentialIssuer)` and `loadCredentialMetadata(host)` ask for `application/json`, and fail
      for metadata whose `credential_issuer` is not the requested identifier, whose data "MUST NOT be used"
      (OpenID4VCI 1.0, 12.2.4)
    - Add `IssuerMetadataValidator` in `vck`, validating signed credential issuer metadata (OpenID4VCI 1.0, 12.2.3)
      for the identifier it was requested for, signed with the access certificate (WRPAC) of the provider in `x5c`
      (ETSI TS 119 472-3 V1.1.1, 4.2), whose chain leads to an anchor of the WRPAC providers. It returns a report, and
      the metadata with the signing WRPAC if accepted; a policy not requiring trust lets a wallet warn about an
      untrusted provider instead of rejecting it
    - The metadata have to carry `issuer_info` holding its registration certificate (`registration_cert`),
      which is validated as for relying parties, has to be issued to the identifier of the WRPAC, and has to register
      the provider with an entitlement of attestation providers (ETSI TS 119 472-3 V1.1.1, 4.2.3;
      ETSI TS 119 475 V1.2.1, A.2). Accepted metadata come with a `ValidatedCredentialIssuer`
    - Add `IssuerMetadataValidation.untrustedMetadata` and `LoadedIssuerMetadata.Signed.untrustedMetadata`, the
      metadata whatever the decision if their signature and subject passed, and
      `parseCredentialMetadataIgnoringTrust(loaded)` in `OpenId4VciProtocolClient` and `OpenId4VciKtorClient`, which
      parses them without a validated credential issuer, so that a wallet can continue after warning the user, e.g.
      about an untrusted WRPAC or a rejected WRPRC
    - `IssuerMetadataValidator` keeps the requirements of the EUDI Wallet ecosystem out of `parsing` and `signature`:
      the signature is verified with the key the metadata assert, the `x5c` leaf or a `jwk`; metadata without a WRPAC
      in `x5c`, or with one carrying no identifier, fail `trust`; `issuer_info` is checked by the new named check
      `registration` of `IssuerMetadataChecks`, required by every policy, which fails without exactly one
      `registration_cert`. `IssuerMetadataValidation.untrustedRegistration`, also on `LoadedIssuerMetadata.Signed`,
      carries its payload whatever the decision. As the WRPRC has to be linked to the identifier of a WRPAC, metadata
      without a WRPAC are rejected under every policy, and accepted metadata always come with an `issuer`
    - Add `IssuerMetadata.issuerInfo` with `IssuerInfo`, whose `data` is a JSON element, and
      `OpenIdConstants.IssuerInfo`
    - Add `OpenId4VciServer.issuerInfo`, served in the signed metadata
    - Renamed `WalletService` (in `vck-openid`) to `OpenId4VciClient`
    - Renamed `OpenId4VciClient` (in `vck-openid-ktor`) to `OpenId4VciKtorClient`
    - Renamed `CredentialIssuer` (in `vck-openid`) to `OpenId4VciServer`
    - Add `OpenId4VciProtocolClient` in `vck-openid`, returning `HttpExchange`s for the requests to the credential issuer
      (metadata, nonce, credential), built on `OAuth2ProtocolClient`, which handles DPoP for the credential issuer with
      the credential issuer's own nonces. `credentialRequest` decodes the response into `ReceivedCredential`s, see
      `OpenId4VciClient.decodeCredentialResponse`
    - Move `CredentialIdentifierInfo` to `vck-openid` (`at.asitplus.wallet.lib.oidvci`), deprecate the typealias left
      in `vck-openid-ktor`; the serialized form is unchanged
    - `OpenId4VciKtorClient` sends the requests of `OpenId4VciProtocolClient` and `OAuth2ProtocolClient` in the order of each
      flow, keeping its API
    - Fix: Credential requests use only DPoP nonces of the credential issuer, never the one of the authorization server
      from the token response, as nonces are only accepted by the server that issued them (RFC 9449 9.)
    - Add `OpenId4VciProtocolClient.loadCredentialOffer` and `OpenId4VciClient.loadCredentialOffer` to load a credential
      offer passed by value or by reference; the resource at `credential_offer_uri` must be the JSON-encoded offer, so
      another offer URL or a redirect in its place is rejected
    - Deprecate `WalletService.parseCredentialOffer`, which retrieved offers passed by reference with the
      `remoteResourceRetriever` of `OpenId4VciClient`; that constructor parameter is only used by the deprecated method
    - Deprecate `OpenId4VciClient.parseCredentialResponse`, which decodes credentials without validating them: use
      `decodeCredentialResponse` and `ReceivedCredential.prepareCredentialStorage`. The overloads without the
      originating `CredentialRequest` also accept a plain response even if the request asked for an encrypted one
    - Add `OpenId4VciProtocolClient.createCredential`, whose proof JWTs name the `client_id` of its `OAuth2Client` as the
      issuer (OID4VCI 1.0 Appendix F.1); `OpenId4VciClient.createCredential` takes it as the new parameter `clientId`
    - Deprecate `OpenId4VciClient.clientId`, which only remains the default for `OpenId4VciClient.createCredential`;
      the `client_id` belongs to `OAuth2Client`
    - Add `ProofCreator`, creating the `proofs` of a credential request of one proof type (OpenID4VCI 1.0, Appendix F),
      with `JwtProofCreator` (`jwt`, F.1, signed with its `keyMaterial`, with a key attestation if the issuer requires
      one) and `AttestationProofCreator` (`attestation`, F.3). `OpenId4VciClient` takes `proofCreators` and uses the
      first proof created, in their order, for each credential request: if one fails, e.g. as it can not load a key
      attestation the issuer requires, the next one is asked. The request fails if none creates a proof although the
      issuer lists `proof_types_supported`, as `proofs` are required then (8.2)
    - Deprecate the constructor of `OpenId4VciClient` taking `keyMaterial`, `loadKeyAttestation`,
      `selectProofJwtKeyBinding`, and `clock`, which creates a `JwtProofCreator` of them, followed by an
      `AttestationProofCreator` if `loadKeyAttestation` is set, as before
    - Extend `KeyAttestationInput` to contain the requirements of the issuer as `KeyAttestationRequired`
      from issuer metadata, and deprecate `KeyAttestationInput.preferredKeyStorageStatusPeriod`, use
      `requirements?.preferredTtl` instead
    - Add `OpenId4VciClient.prepareCredentialRequests(tokenResponse, metadata, credentialFormats, ...)`, preparing one
      `PreparedCredentialRequest` per credential the access token grants, each with the configuration of its
      `credential_configuration_id` (OpenID4VCI 1.0, 5.1.1), or of its `scope`, which its proof and the decoding of its
      response depend on. Overloads prepare every credential the token grants, or the given
      `credentialConfigurationIds`. Create each request with `createCredential(request, metadata, clientNonce, ...)`
      right before sending it, with a proof for its own configuration and its own `c_nonce`, so that credentials of
      different formats can be requested with one access token, also from a credential issuer that accepts each
      `c_nonce` only once
    - Fix: `OpenId4VciClient.createCredential(tokenResponse, metadata, credentialFormat, ...)` creates requests only for
      the credentials of `credentialFormat` the token grants, instead of for every credential it grants with a proof
      for `credentialFormat`, and fails if it grants none of them. Authorization details of the token response without
      a `credential_configuration_id`, which is REQUIRED (5.1.1), are rejected
    - Add overloads of `OpenId4VciKtorClient.startProvisioningWithAuthRequestReturningResult` and
      `OpenId4VciKtorClient.loadCredentialWithOfferReturningResult` taking several `CredentialIdentifierInfo`s of one
      credential issuer, requesting all of them with one authorization and one token, e.g. as a pre-authorized code can
      usually be used only once. They are requested with `scope` if every one of them has one, else with
      `authorization_details` (OpenID4VCI 1.0, 12.2.4). `ProvisioningContext.credentials` keeps them during the
      authorization in the browser; a context stored by an earlier version requests its `credential`
    - Fix: `OpenId4VciKtorClient` requests a fresh `c_nonce` for each credential request, as the credential issuer may
      accept each one only once (13.8), and sends a request once more with a new one if the credential issuer rejects it
      with `invalid_nonce` (8.3.1.2), see `OpenId4VciProtocolClient.isInvalidNonce`. Each credential is requested and
      decoded with its own configuration, so that credentials of different formats can be issued in one flow
    - Fix: Proof JWTs of `OpenId4VciKtorClient` name the `client_id` of the OAuth 2.0 client that requested the token,
      instead of the one of `OpenId4VciClient`, which differed when the OAuth 2.0 client was passed separately
    - Add a constructor to `OpenId4VciKtorClient` taking the app's ktor `HttpClient`, the `OAuth2Client` (the only
      source of the client ID), the `OpenId4VciClient` and a `ClientAttestation`, so that each value is passed once.
      Deprecate the constructor taking `engine`, `cookiesStorage`, `httpClientConfig` and an `OAuth2KtorClient`, whose
      HTTP configuration it silently preferred over its own
- OAuth 2.0 authorization server:
    - BREAKING: `AttestationBasedClientAuthenticationService` takes a `ClientAttestationValidator` (in `vck`) instead
      of `verifyJwsObject`: configure it with the anchors of the wallet providers, which have to issue the
      certificate in `x5c` signing client attestations (EUDI TS3, 2.2.1.2), and a status list token resolver for
      `client_status`. Without anchors, client attestations are rejected; before, the default accepted any client
      attestation verifying with the key it carried
    - Add `AttestationBasedClientAuthenticationService.validate(httpRequest, clientId, validatedClientKey, policy)`,
      reporting the client attestation with its proof of possession; `authenticateClient` delegates to it. The
      challenge is consumed only if the client attestation is accepted, `client_status.status` is resolved if a
      status list token resolver is configured, and an expired `client_status` fails with `use_fresh_attestation`
      instead of `invalid_client`. A client attestation no longer needs `iat`, a client attestation PoP needs `aud`
      also without `issuerIdentifier` (draft-ietf-oauth-attestation-based-client-auth-10, 5.1, 5.2)
    - Fix: A pushed authorization request passing a request object in `request` is rejected, if the request object's
      `client_id` differs from the `client_id` parameter (RFC 9101, 6.3)
- OAuth 2.0 client:
    - Add `OAuth2ProtocolClient` in `vck-openid`, implementing the client side of OAuth 2.0 (PAR, JAR, token requests,
      token introspection, userinfo) including DPoP and attestation-based client authentication, without sending
      requests itself: each call returns an `HttpExchange`, whose requests (`ProtocolRequest`) callers send with any
      HTTP stack. `ProtocolRequest.Retryable` marks the requests that are sent again when the server asks for a DPoP
      nonce or an attestation challenge, with their `attempt`. The `PreparedHttpRequest` of each request carries its
      `body` as `HttpBody`, with the `contentType` to send as `Content-Type`; its `headers` never contain `Content-Type`
    - `OAuth2KtorClient` sends the requests of `OAuth2ProtocolClient`, keeping its API
    - Move `TokenResponseWithDpopNonce`, `LoadInstanceAttestationInput` and `OpenUrlForAuthnRequest` to `vck-openid`
      (`at.asitplus.wallet.lib.oauth2`, the latter two nested in `OAuth2ProtocolClient`), deprecate the typealiases
      left in `vck-openid-ktor`
    - Deprecate `OAuth2KtorClient.callTokenIntrospection` with the parameters `token` (never used) and `retryCount`
      (now ignored), replace with the overload without them
    - Fix: A retried token introspection request passes `issuerMetadata` to `loadInstanceAttestation`
    - `RemoteOAuth2AuthorizationServerAdapter` loads the authorization server metadata and the user info through
      `OAuth2ProtocolClient`; the DPoP proof for the userinfo endpoint uses the nonce the userinfo endpoint provided,
      instead of the nonce of the token response
    - `OAuth2ProtocolClient` keeps DPoP nonces from responses of the authorization server (for requests with client
      authentication) apart from those of resource servers (for requests with an access token), even on the same
      origin, as RFC 9449 9. requires; `OAuth2KtorClient.applyToken` falls back to the latest nonce of the resource
      server at that origin
    - Add `ClientAttestation` in `vck-openid` (`at.asitplus.wallet.lib.oauth2`), holding the instance attestation loader
      together with the key it attests; `OAuth2ProtocolClient` takes it as one parameter, and signs DPoP proofs with
      its key by default (EUDI TS3 binds the DPoP key to the Wallet Instance Attestation), else with an ephemeral key
    - Add constructors to `OAuth2KtorClient` and `RemoteOAuth2AuthorizationServerAdapter` taking the app's ktor
      `HttpClient`, whose copy without following redirects sends the requests, and a `ClientAttestation`; the DPoP key
      defaults to the attested key, so that refresh tokens remain usable after the app restarts. Deprecate the
      constructors taking `engine`, `cookiesStorage` and `httpClientConfig`
    - Add `OAuth2KtorClient.clientAttestation`, deprecate `OAuth2KtorClient.loadInstanceAttestation`
    - Form-encoded requests (PAR, token, token introspection) are sent as `application/x-www-form-urlencoded` without
      `charset` in the `Content-Type`, as the media type defines no such parameter
    - Change: `BuildDPoPHeader`/`BuildClientAttestationJwt`/`BuildClientAttestationPoPJwt` get a parameter `issuedAt`
      that is set without applying the clock skew, so callers need to set it on their own
- Token introspection with JWT responses (RFC 9701):
    - BREAKING: Remove `TokenIntrospectionRequest.responseFormat` and `TokenIntrospectionRequest.ResponseFormat`, as
      no specification defines the form parameter `response_format`: a JWT response is requested with the header
      `Accept: application/token-introspection+jwt` (RFC 9701, 4)
    - BREAKING: `TokenIntrospectionJwtResponse` holds the signed JWT (`JwsCompactTyped<TokenIntrospectionJwtPayload>`)
      and is no longer serialized as `{"jwt": …}`; `toHttpResponse()` sends the JWT itself as body with
      `Content-Type: application/token-introspection+jwt` (RFC 9701, 5)
    - Add `TokenIntrospectionJwtPayload`, with the claims `iss`, `aud`, `iat` and `token_introspection` that RFC 9701, 5
      requires, instead of the members of the introspection response at the top level of the JWT
    - BREAKING: The constructor parameter `signIntrospectionJwt` of `SimpleAuthorizationService` signs a
      `TokenIntrospectionJwtPayload`
    - `SimpleAuthorizationService.tokenIntrospection` answers with a JWT when the `Accept` header of the request asks for
      `application/token-introspection+jwt`, with the authorization server as `iss` and the authenticated client, i.e.
      the resource server, as `aud`; without client authentication it refuses such requests with `invalid_client`
      (status 400, RFC 9701, 5)
    - BREAKING: `verifyTokenIntrospectionJwt` of `OAuth2ProtocolClient`, `OAuth2KtorClient` and
      `RemoteOAuth2AuthorizationServerAdapter` is a `VerifyJwsObjectFun?`, `null` by default. When set, token
      introspection requests JWT responses, and accepts only those with `typ` `token-introspection+jwt`, a verified
      signature, the authorization server as `iss` and the `client_id` of the client as `aud`; when `null`, it requests
      JSON responses. Before, a JWT was accepted even when not requested, and by default without verifying it
    - Add `MediaTypes.Application.TOKEN_INTROSPECTION_JWT`
    - BREAKING: `TokenIntrospectionResponse.audience` is a `Set<String>?`, as `aud` may be a single string or an array
      (RFC 7662, 2.2; RFC 7519, 4.1.3): responses with an array failed to parse. `TokenIntrospectionJwtPayload.audience`
      is a `Set<String>`, and the client accepts JWT responses that list its `client_id` in `aud`. Add
      `JwtAudienceSerializer`, which decodes both forms and encodes a single audience as string
    - Fix: `RemoteOAuth2AuthorizationServerAdapter.getTokenInfo` sends `token_type_hint` `access_token`, instead of the
      scheme of the `Authorization` header (`DPoP`, `Bearer`), or the token itself for a header without scheme, which
      are no token type hints (RFC 7009, 4.1.2). Add `OpenIdConstants.TOKEN_TYPE_HINT_ACCESS_TOKEN` and
      `TOKEN_TYPE_HINT_REFRESH_TOKEN`
    - Add `TokenIntrospectionResponse.confirmationClaim` (`cnf`) and `TokenInfo.confirmationClaim`:
      `SimpleAuthorizationService.tokenIntrospection` conveys the binding of a DPoP-bound access token as `cnf` with the
      JWK SHA-256 thumbprint in `jkt`, and `token_type` `DPoP` (RFC 9449, 6.2), and
      `RemoteOAuth2AuthorizationServerAdapter.getTokenInfo` passes it on, so that a resource server can check that the
      DPoP proof of a request is signed with that key (RFC 9449, 7.1)
- HTTP error handling:
    - Add `HttpErrorResponseException` and `ProblemDetails` in `vck-openid` (package `at.asitplus.wallet.lib`), so
      OAuth 2.0 errors and RFC 9457 problem details of non-success responses are available without a ktor client.
      The exception carries `status` and `headers` instead of a ktor `HttpResponse`
    - Add `OAuth2Error?.dpopNonce(Headers)` and `OAuth2Error?.attestationChallenge(Headers)` in `vck-openid`
    - BREAKING: `HttpErrorResponseException` in `vck-openid-ktor` is a deprecated typealias of the new class, and no
      longer a ktor `ResponseException`, so catching either name catches every error response, also of exchanges sent
      without ktor. Its `response` and the constructors taking an `HttpResponse` are removed, use `status`, `headers`
      and `responseBody`; it is still an `IllegalStateException`
    - Deprecate the typealiases `HttpErrorResponseException` and `ProblemDetails` in `vck-openid-ktor`, replace with
      the classes from `vck-openid`
    - Deprecate `HttpErrorResponseException.dpopNonce()` and `HttpErrorResponseException.attestationChallenge()` in
      `vck-openid-ktor`, replace with `oauth2Error.dpopNonce(headers)` and `oauth2Error.attestationChallenge(headers)`
- Server-side HTTP responses:
    - Add `PreparedHttpResponse` in `vck-openid` (package `at.asitplus.wallet.lib`), a response with status, headers and
      encoded body, to be written out unchanged with any HTTP server stack. The `body` is an `HttpBody`, with the
      `contentType` to write out as `Content-Type`; the `headers` never contain `Content-Type`
    - Add `OAuth2Exception.toHttpResponse()` for errors of authorization server endpoints: status 400, with `DPoP-Nonce`
      for `use_dpop_nonce` and `OAuth-Client-Attestation-Challenge` for `use_attestation_challenge`
    - Add `OAuth2Exception.toResourceServerHttpResponse(authorizationHeader)` for errors of endpoints accessed with an
      access token (credential, userinfo): status 401 with `WWW-Authenticate` for `invalid_token`, `invalid_dpop_proof`
      and `use_dpop_nonce` (the latter with `DPoP-Nonce`), as RFC 6750 3. and RFC 9449 7.1 and 9. require, else 400;
      `use_attestation_challenge` comes with `OAuth-Client-Attestation-Challenge` here, too
    - Add `toHttpResponse()` for the results of the authorization server: `OAuth2AuthorizationServerMetadata`,
      `AttestationChallengeResponse` (with `Cache-Control: no-store`), `ResponseWithDpopNonce` of PAR (status 201),
      token (with `Cache-Control: no-store` and `Pragma: no-cache`) and userinfo (each with `DPoP-Nonce`),
      `AuthenticationResponseResult.Redirect` (302 with `Location`) and `TokenIntrospectionResult`
    - Add `ResponseWithDpopNonce.attestationChallenge`: `SimpleAuthorizationService.parWithDpopNonce` and
      `tokenWithDpopNonce` provide a fresh attestation challenge with attestation-based client authentication, which
      `toHttpResponse()` sends as `OAuth-Client-Attestation-Challenge` (attestation-based client authentication,
      draft 10, 6.2); `OAuth2ProtocolClient` uses it for the next request, instead of fetching one from the challenge
      endpoint
    - Add `OpenId4VciServer.metadataHttpResponse(acceptHeader)`, serving `signedMetadata()` as `application/jwt` when
      the `Accept` header lists `application/jwt` with a quality not below the one of `application/json`, else
      `metadata` as `application/json` (OID4VCI 1.0, 12.2.2), with `Vary: Accept`
    - Add `toHttpResponse()` for `OpenId4VciServer.Nonce` (with `Cache-Control: no-store` and `DPoP-Nonce`) and
      `OpenId4VciServer.CredentialResponse` (`application/json`, or `application/jwt` when encrypted, each with
      `Cache-Control: no-store`); errors of the credential endpoint convert with
      `toResourceServerHttpResponse(authorizationHeader)`
    - Add `CreatedRequest.loadRequestObjectHttpResponse(params)` in `vck-openid`, serving the request object at the
      verifier's `request_uri` as `application/oauth-authz-req+jwt` (OpenID4VP 1.0, 5.10.1)
    - Add `directPostHttpResponse(redirectUri)` in `vck-openid` (`at.asitplus.wallet.lib.openid`), the answer of the
      verifier's response endpoint for `direct_post` and `direct_post.jwt`: a JSON object with the optional
      `redirect_uri` (OpenID4VP 1.0, 8.2), with `Cache-Control: no-store`
- OpenID for Verifiable Presentations client:
    - Renamed `OpenId4VpWallet` (in `vck-openid`) to `OpenId4VpKtorHolder`
    - Add `OpenId4VpProtocolClient` in `vck-openid`, returning `HttpExchange`s for the requests to the verifier:
      `prepareAuthorizationResponse` fetches the request object from `request_uri` when needed,
      `sendAuthorizationResponse` posts authorization responses and error responses for the response modes
      `direct_post` and `direct_post.jwt`
    - Deprecate `OpenId4VpHolder.startAuthorizationResponsePreparation` and `OpenId4VpHolder.createAuthnResponse`
      taking the request as `String`, which fetch the request object with the `remoteResourceRetriever`, replace with
      `OpenId4VpProtocolClient.prepareAuthorizationResponse`, followed by `OpenId4VpHolder.finalizeAuthorizationResponse`
      for the latter
    - BREAKING: `OpenId4VpHolder` no longer fetches the verifier's JWK Set from a `jwks_uri` in `client_metadata`, which
      OpenID4VP 1.0 does not define (5.1 defines `jwks` only, and requires other metadata parameters to be ignored);
      the keys come from `jwks`, or else from `lookupJsonWebKeysForClient`
    - Fix (security): The `redirect_uri` in the verifier's answer to a posted authorization response must be an absolute
      `https` URI, else sending the response fails, although the verifier has already processed it. Before, any value,
      e.g. a `javascript:` or `intent:` URI, or a custom app scheme, was returned for the wallet to open
    - Fix (security): A request object passed in `request` or `request_uri` must carry the same `client_id` as the
      request it is passed in (RFC 9101, 6.3), else parsing fails with `invalid_request`. Before, the `client_id` the
      wallet was launched with was not compared, so it could name another verifier than the one that signed the
      request object and receives the response
    - The `redirect_uri` is only read from the JSON body of the verifier's answer (OpenID4VP 1.0, 8.2); a `Location`
      header is ignored
    - `OpenId4VpKtorHolder` fetches request objects and sends authorization responses with `OpenId4VpProtocolClient`,
      keeping its API; for `request_uri_method=post`, the form is now sent without `charset` in the `Content-Type`, as
      the authorization response
    - Move `OpenId4VpSuccess` to `vck-openid` (`at.asitplus.wallet.lib.openid`), deprecate the typealias left in
      `vck-openid-ktor`
    - Deprecate `OpenId4VpKtorHolder.FormDataContentPlain`, which is no longer used
    - Add a constructor to `OpenId4VpKtorHolder` taking the app's ktor `HttpClient`, whose copy without following
      redirects sends the requests, and every parameter of `OpenId4VpHolder`, with the holder as `holder: Holder`
      instead of `holderAgent: HolderAgent`. Deprecate the constructor taking `engine` and `httpClientConfig`
    - The deprecated `OpenId4VpHolder` methods of `OpenId4VpKtorHolder.openId4VpHolder` fetch request objects as
      `OpenId4VpProtocolClient` does, i.e. the form posted to `request_uri` has no `charset` either
    - For `direct_post.jwt`, an error response that can't be encrypted, e.g. as the verifier passed no suitable key,
      is sent without encryption, as OpenID4VP 1.0, 8.3.1 allows; before, creating it failed, so that
      `OpenId4VpKtorHolder` sent nothing at all. A presentation is never sent without encryption
    - Fix: Error responses over the Digital Credentials API follow OpenID4VP 1.0, A.4: `data` is an object with the
      single property `error`, never encrypted, also for `dc_api.jwt`; before, the whole error including `state` and
      description was passed in `response`, encrypted for `dc_api.jwt`, which verifiers could not process
    - `OpenId4VpKtorHolder` logs the `client_id`, response mode, and `response_uri` or `redirect_uri` of a request
      instead of the whole request, including its request object and `client_metadata`, and the URL of a posted
      response instead of the response
- OpenID for Verifiable Presentations verifier:
    - Add `error`, `errorDescription` and `errorUri` to `AuthenticationResponseParameters`, so that authorization error
      responses keep their parameters when decoded from a form post (OpenID4VP 1.0, 8.2), the payload of an encrypted
      response (8.3.1), or the `data` of a Digital Credentials API response (A.4)
    - BREAKING (binary): The constructor and `copy` of `AuthenticationResponseParameters` gain these trailing
      parameters; calls with named or leading positional arguments still compile
    - Fix: A response violating the encryption its request requires (`direct_post.jwt`, `dc_api.jwt`) consumes the
      request's nonce and ephemeral encryption key along with the request; before, the nonce stayed valid and the key
      stayed stored until evicted
    - `OpenId4VpVerifier` and `DcApiVerifier` share one lifecycle for responses: request, nonce and ephemeral
      encryption key are consumed before any validation that can fail, and the key is removed also for responses that
      were not encrypted
    - A Digital Credentials API response to `OpenId4VpVerifier`, or a response to a signed DC API request from an
      origin not in its `expected_origins`, now fails `validateAuthnResponse` instead of only its
      `vpTokenValidationResult`; the request is consumed either way
    - BREAKING: `AuthnResponseResult` is a sealed interface with the subtypes `Success` (with the non-null
      `vpTokenResult`, formerly `vpTokenValidationResult`, and `request`) and `Error` (with the wallet's `error` as
      `OAuth2Error`, and `request`); `request` is non-null. Migrate
      `result.vpTokenValidationResult?.getOrThrow()` to a `when` over both subtypes, e.g.
      `is AuthnResponseResult.Success -> result.vpTokenResult.getOrThrow()` and
      `is AuthnResponseResult.Error -> showError(result.error)`
    - Fix: `OpenId4VpVerifier` and `DcApiVerifier` process authorization error responses of the wallet (OpenID4VP 1.0,
      8.2, A.4) as `AuthnResponseResult.Error`, ending the request like a presentation, instead of reporting them as
      invalid presentations (`direct_post`, DC API) or failing (`direct_post.jwt`). Answer them with
      `directPostHttpResponse()` like presentations
    - Accept plaintext authorization error responses for `direct_post.jwt` (OpenID4VP 1.0, 8.3.1) and `dc_api.jwt`
      (A.4), as OpenID4VP allows them although OpenID4VC HAIP requires encrypted responses; an error carries no
      credential, and a plaintext `vp_token` is still rejected
    - Reject authorization error responses violating RFC 6749, 4.1.2.1 (`error` blank or with illegal characters,
      illegal characters in `error_description` or `error_uri`, either of them without `error`), combining `error`
      with `vp_token` or `code`, and responses passing parameters next to an encoded `response`
    - Fix: `DcApiVerifier` returns the new `Iso180137AnnexCError` with the status of an ISO/IEC 18013-7 Annex C device
      response with an error status (ISO/IEC 18013-5, 10.3.6), which is the only error Annex C can convey, instead of
      failing as for a malformed response; a device response with an error status and documents still fails.
      BREAKING: `Iso180137AnnexCWrapper` and `Iso180137AnnexCError` implement the new sealed `Iso180137AnnexCResult`,
      a further subtype of `DcApiResponseResult`
    - Add `EphemeralEncryptionKeyService.discardKey(identifier)`, removing a key without decoding it
    - `OpenId4VpVerifier` and `DcApiVerifier` validate every presentation with a `CredentialValidator` and report the
      whole response as a `ValidationReport`, configured with the new constructor parameters `credentialValidator`
      and `presentationPolicy`; the default policy requires authorized issuers, so without trust anchors every
      presentation is rejected in the report. `VpTokenValidationResultDCQL.presentationValidations` holds the
      validated presentations by credential query
    - BREAKING: `AuthnResponseResult.Success` and `Iso180137AnnexCWrapper` have the non-null `validationReport`, and
      `Iso180137AnnexCWrapper` the validated `presentationValidations`, both without defaults in their constructors
    - BREAKING (behavior): `OpenId4VpVerifier` and `DcApiVerifier` validate every presentation once, with
      `credentialValidator` under `presentationPolicy`, and project the legacy results from that validation:
      an accepted presentation becomes its `VerifyPresentationResult`, with the `CredentialFreshnessSummary` of its
      report, a rejected one fails with the cause of its first rejecting check
      (`PresentationValidationResult.rejection(policy)`), and `submissionRequirementsValidationResult` is the
      `submissionRequirements` check of the report. So what the legacy verifier accepted with a summary that is not
      fresh, e.g. expired, revoked, or with a status that can not be resolved, fails whenever `presentationPolicy`
      requires it, and by default every presentation fails without trust anchors. A status that the policy does not
      resolve is reported as `TokenStatusValidationResult.Rejected` instead of `Valid`. Transaction data can no longer
      be skipped through `ValidatorSdJwt(verifyTransactionData = false)`. Annex C `documents` hold the accepted
      documents only: a rejected document no longer fails `validateAuthnResponse`, while a document of a type that
      has not been requested still does
    - Add `AuthnResponseResult.Success.presentationValidations`; deprecate `AuthnResponseResult.Success.vpTokenResult`,
      `VpTokenValidationResultDCQL.credentialQueryResponseValidations`, `submissionRequirementsValidationResult`, and
      `presentationResults`, and `Iso180137AnnexCWrapper.documents`, in favor of `validationReport` and
      `presentationValidations`
    - Deprecate the constructors of `OpenId4VpVerifier` and `DcApiVerifier` taking `verifier` and
      `verifyCoseSignature`, which no longer take effect, and their property `verifier`; the new primary
      constructors omit both. Deprecate `NonceChallengeVerifier.verifier`, its constructor taking it, and the
      presentation methods of `ChallengeSession`, in favor of `CredentialValidator` with `ChallengeSession.context()`
    - `MapStore.remove` is documented to be atomic: of concurrent calls for one key, at most one returns the value, as
      `DefaultMapStore` does; custom stores passed to the verifiers need to guarantee this, so that a request is
      answered at most once
- OpenID data classes:
    - BREAKING: `VerifierInfo.data` is a `VerifierInfo.Data` of `StringData` or `ObjectData` instead of `String`, as OpenID4VP 1.0 allows a string or a JSON object. `VerifierInfo` can still be created with a `String`, or with a `JsonObject`
    - Moved `Base64URLTransactionDataSerializer` to openid-data-classes
    - BREAKING: Make `IssuerMetadata.supportedCredentialConfigurations` non-null without a default, as
      `credential_configurations_supported` is REQUIRED in OID4VCI; issuer metadata without it now fails to deserialize
- ETSI data classes:
    - BREAKING: Align LoTE digital-identity JSON member names and representations with TS 119 602 Annex A.1:
      `PublicKeyValue` is a `JsonWebKey`, while `SubjectKeyIdentifier` and `OtherId` are strings; absent
      `x509Certificates` is now `null`. Other-list pointers carry `LoTEQualifiers` containing `LoTEQualifier` objects, including a required MIME type
    - BREAKING: Policy and legal-notice arrays must use one alternative consistently. Open service, trusted-entity and
      associated-body extensions preserve their JSON `content`
    - Accept a plain string as `LoTELegalNotice`, as the Annex A.1 JSON schema declares and published lists use it,
      in the new `PolicyOrLegalNoticeItem.legalNoticeText`
    - Allow an explicitly null `NextUpdate` for closed lists while keeping that member required; accept optional
      certificate `encoding` and `specRef` metadata without discarding the certificate
    - Reject empty required arrays, empty digital identities, null certificate wire entries, missing scheme-operator
      and associated-body website contacts, and timestamps without a four-digit year. Trusted-entity contacts need not
      contain both an email address and a website, as published lists contain only one of them. Other
      `ListAndSchemeInformation` requirements remain unchanged
    - BREAKING: `WrpClaim.path` is a claims path pointer of `WrpClaimPathSegment`s (a name, `null` for all elements
      of an array, or an index), and `WrpClaim.values` a list of `WrpClaimValue`s (a string, integer, or boolean), as
      ETSI TS 119 475 V1.2.1, B.2.10 refers to OpenID4VP for them; `WrpClaim.named(...)` creates a path of names. A
      WRPRC with `null` or an index in a path could not be parsed before. Registered paths authorize requested claims
      by coverage: a registered ancestor covers descendants, and `null` covers an index or `null`. JSON and CWT
      decode typed segments and values; empty paths and
      indices above `UInt.MAX_VALUE` are rejected. kotlinx-serialization CBOR also reads an empty map as `null`
    - BREAKING: Align `WrpPayload` with the multiplicities of ETSI TS 119 475 V1.2.1, Annex B and Tables 7 to 10:
      `policyId` has no default, so it is always encoded and a WRPRC without `policy_id` no longer passes as
      carrying the WRPRC policy (6.1.3); `supportUri` and `supervisoryAuthority` are required, `infoUri` is
      optional; `purpose`, `credentials` and `providesAttestations` are `null` when absent, as only service
      providers or attestation providers carry them; `WrpCredential.claim` is `null` when absent;
      `WrpIntermediary.sub` is required. Empty `srv_description`, `entitlements`, `purpose`, `credentials`,
      `claim` and claim `values` are rejected. Add `WrpConstants.ENTITLEMENTS` (A.2)
    - BREAKING: Model the WRPRC fields for which the register allows several values (ETSI TS 119 475 V1.2.1,
      Annex B) as lists: `WrpPayload.subjectLegalNames`, `infoUris`, `supportUris`, and
      `WrpSupervisoryAuthority.emails`, `phones`, `uris`. They are always encoded as arrays, and also decoded from a
      single string, as in Annex C, in JSON and CWT; empty arrays are rejected. Deprecate `subjectLegalName`,
      `infoUri`, `supportUri`, `email`, `phone`, and `uri`, which return the first entry. `privacy_policy` stays a
      single string, since Table 7 maps it from the single `policyURI` of a Policy (B.2.8)
    - WRPRC validation no longer requires `name` (B.2.1), but requires an entitlement of A.2 (GEN-5.2.4-03),
      `provides_attestations` only for attestation providers (B.2.1), and `purpose` for presentation (GEN-5.2.4-06)
    - WRPRC linkage also accepts the WRPAC of the intermediary named in `intermediary.sub`, who presents the WRPRC of
      the relying party it acts for (ETSI TS 119 475 V1.2.1, 4.5, Table 10), for requests and issuer metadata;
      `act.sub` of GEN-5.2.4-09 contradicts Table 10 and is not supported. Add `ValidatedRelyingParty.intermediated`
      and `ValidatedCredentialIssuer.intermediated`, telling whether the WRPAC is the one of that intermediary
    - An ISO mdoc request whose WRPRCs identify different relying parties fails `registration`, as the WRPAC of an
      intermediary is associated to one relying party (CIR (EU) 2025/848, Annex I, point 16, as amended by CIR (EU)
      2026/1730)
    - BREAKING: Remove `DocRequestInfo.euWrpRegistrarInfo` and the classes `WrpRegistrarInfo` and `WrpIdentifier`:
      CIR (EU) 2026/1731, Annex XII voids the registrar information of ETSI TS 119 472-2 V1.2.1 (ISO/IEC
      18013-REQ-08 to -11), so an ISO mdoc request carries only `euWrprc`
    - BREAKING: Model `srv_description` as `WrpPayload.serviceDescription`, the localized versions of the description
      of the one service a WRPRC is issued for (ARF Annex 2, RPRC_09), encoded as an array of `WrpLangString`s; it is
      also decoded from an array of arrays (ETSI TS 119 475 V1.2.1, B.2.1, Annex C), in JSON and CWT, into the
      descriptions of all its arrays; arrays mixed with objects are rejected. Deprecate `srvDescription`, which returns
      `serviceDescription` as the only array
- ISO mdoc data classes:
    - Encode issuer-signed items with the bytes they were decoded from (`ByteStringWrapper.serialized`) instead of
      re-encoding their value, so items an issuer encoded differently, e.g. in another key order like the EUDI
      reference issuer, keep matching their digests (ISO/IEC 18013-5:2021, 9.1.2.5). `serialized` of items from
      `IssuerSignedList.fromIssuerSignedItems` holds the encoded `IssuerSignedItem` like a decoded item, no longer the
      tag-24-wrapped `IssuerSignedItemBytes`
    - Add `IssuerSigned.fromIssuerSignedLists(...)` and `StoreEntry.Iso.discloseIssuedItem(...)`; mdoc presentations
      disclose items with the bytes they were issued with
    - Serialize `DocRequest.itemsRequest` and `DeviceRequest.deviceRequestInfo` again with the bytes they were decoded
      from (`ByteStringWrapper.serialized`) instead of encoding their value anew, using the new
      `ReserializableByteStringSerializer`, as `readerAuth` and `readerAuthAll` sign exactly these bytes
      (ISO/IEC 18013-5:2021, 9.1.4). A request serialized again, e.g. to pass it on within a wallet, no longer verified
      if its verifier encoded it in another key order, e.g. `systemSpecs` before `zkRequired` in a `zkRequest`
    - BREAKING: `SessionTranscript` is a sealed interface with one subtype per handover: `SessionTranscript.Qr` and
      `SessionTranscript.Nfc` (both `SessionTranscript.Proximity`, with `deviceEngagementBytes` and
      `eReaderKeyBytes`), `SessionTranscript.DcApi`, and `SessionTranscript.OpenId4Vp`, each with its `handover`. Its
      new `SessionTranscriptSerializer` decodes every kind of handover by its shape, also an NFC transcript, which could
      not be decoded before, and re-encodes the canonical encoding to the same bytes. The properties
      `deviceEngagementBytesOid`, `eReaderKeyBytesOid`, `nfcHandover`, `dcapiHandover`, and `openId4VpHandover` are
      removed; deprecate `SessionTranscript.forQr`, `forNfc`, `forDcApi`, and `forOpenId` in favor of the constructors
      of the subtypes. The encoding is unchanged
- CSC data classes:
    - BREAKING: Split CSC API into a new `api` subfolder and add the `datamodel` package
    - Implement CSC Data Model 1.0.0
- Java interop:
    - Java could not instantiate data classes whose constructor takes a `kotlin.time.Duration` or an
      unsigned integer, because the Kotlin compiler hides such constructors from Java. Add Java-safe constructors, and
      accessors for the hidden properties, taking durations in seconds (`…Seconds`) or milliseconds (`…Milliseconds`), and
      unsigned integers as `Long` (`…AsLong`, values outside of `UInt` are rejected):
        - `KeyAttestationRequired` (`preferredTtlSeconds`), `TokenResponseParameters` (`expiresSeconds`,
          `intervalSeconds`), `CredentialResponseParameters` (`intervalSeconds`), `PushedAuthenticationResponseParameters`
          (`expiresSeconds`), and the accessor `IssuerMetadata.preferredClientStatusPeriodSeconds`
        - `ValidationPolicy` and `TimeScope` (`timeLeewayMilliseconds`), whose Java constructors take the leeway at a
          different position to keep their JVM signatures distinct
        - CSC `KeyParameters` (`lenAsLong`) and `CredentialInfo` (`multisignAsLong`)
        - `EuPidCredential` (`sexAsLong`) and `MobileDrivingLicence` (`heightAsLong`, `weightAsLong`, `ageInYearsAsLong`,
          `ageBirthYearAsLong`)
- ISO mDoc Zero-Knowledge Proofs:
    - In `IsoMdocZkBackend.generate()` add a `timestamp` to pass as the creation timestamp of the proof

Release 8.0.0:

New features:

- Generate holder-side ISO mDoc zero-knowledge proofs through pluggable backends, including the new `vck-longfellow` module.
- Present mDocs through direct ISO 18013-5 Device Retrieval, including matching and multi-document responses.
- Use encrypted OpenID4VP authorization requests and request-specific keys for encrypted presentation responses.
- Encrypt OpenID4VCI credential requests and responses with keys bound to each credential request.
- Configure trust for credential issuers and relying parties, including WRPAC and WRPRC validation for EU wallet presentations.
- Filter EU Lists of Trusted Entities by profile and provide trust anchors for issuers and status list signers.
- Use OAuth 2.0 attestation-based client authentication Draft 10, combined DPoP proofs, and transaction codes in pre-authorized issuance flows.

Technical changes and migration notes:

- Build:
    - Upgrade the Android JVM target to 17 for compatibility with `vck-longfellow`
    - Upgrade to the 20260828 conventions plugin and AGP 9
    - Migrate Android library targets to the new Kotlin Multiplatform Android library plugin API
    - Remove the conventions plugin submodule and version catalog workarounds
    - Remove obsolete build hacks
- ETSI data classes:
    - Normalize decoded RFC 5646 language tags to lowercase instead of rejecting non-lowercase input
    - Add `WalletRelyingParty` ETSI data classes for `WRPAC` and `WRPRC` validation
- ISO mdoc data classes:
    - BREAKING: Update `ZkDocumentData.timestamp` type to `Instant` instead of `DateTime` to conform to upcoming ISO-18013-5 draft
    - Add support for correctly (de-)serializing RFC9360-conformant single-chain cbor-encoded `ZkDocumentData`
    - Add missing equality overrides for `ZkDocumentData`, `ZkSignedItem`
- Openid data classes:
    - Add fields `eUWrprc` and `euWrpRegistrarInfo` to data class `DocRequestInfo`
- ISO mDoc Zero-Knowledge Proofs:
    - Add the `ZkRequest`-based ISO mDoc ZK presentation path and convert DCQL ZK metadata into `ZkRequest` for holder-side proof generation
    - Add the `IsoMdocZkBackend`, `IsoMdocZkBackendRegistry`, `IsoMdocZkEngine`, and `IsoMdocZkProof` extension layer
      for application- and library-provided proving systems
    - Add holder-side ZK proof generation and optional plain-mDoc fallback through `VerifiablePresentationFactory`
    - Add backend routing for ISO mDoc ZK system specifications, including application-defined proving systems and
      backend-specific parameter serializers
    - BREAKING: Rename `ZkSystemSpec.zkSystemId` to `id` while retaining `zkSystemId` on the wire
    - Rename `ZkMetadata.IsoMdocZk.zkInfo` to `zkRequest`, change DCQL ZK numeric parameters from `Int` to `Long`,
      and update the ZK integration APIs to use `ZkSystemSpec`
    - Remove the unused `ZkInfo` and `ZkSystem` preparation abstractions
    - Add `vck-longfellow` module containing an implementation of a registerable `Longfellow-ZK` backend
- Credentials:
    - In `SubjectCredentialStore.StoreEntry` make the `schemeIdentifier` non-nullable. Deserialization of old previously stored entries need to be handled by calling applications.
    - Derive SD-JWT Digital Credentials API identifiers from the JWT ID or serialized credential instead of the subject
    - Preserve and validate every status mechanism when a credential's `status` object contains both `status_list` and `identifier_list`; combined values are exposed through `StatusListInfo.tokenStatusInfo` while the 7.0.1 `RevocationListInfo` properties and singleton behavior remain compatible
- Verifiable Presentations:
    - Compute ISO mDoc `DeviceAuthentication` signatures automatically using the `calcIsoSessionTranscript` callback instead of requiring `calcIsoDeviceSignaturePlain` 
    - Replace `PresentationRequestParameters.calcIsoDeviceSignaturePlain` with the `PresentationRequestParameters.calcIsoSessionTranscript` callback to return a nullable `SessionTranscript`. DeviceSignature and DeviceAuth is now calculated based on the Transcript.
    - Add optional `signDeviceAuthDetached` parameter to `HolderAgent` and `VerifiablePresentationFactory` to centralize ISO mDoc device authentication within the holder
- OpenID for Verifiable Presentations:
    - Deprecate Presentation Exchange APIs in favor of DCQL, since OpenID4VP 1.0 only supports DCQL
    - Implement direct presentation requests and responses according to ISO 18013-5 Device Retrieval with new subtypes `CredentialPresentationRequest.IsoDeviceRetrieval`, `CredentialPresentation.IsoDeviceRetrievalPresentation`, `IsoDeviceRetrievalMatchingResult` for `CredentialMatchingResult`, `HolderIsoDeviceRetrievalQueryMatchingResult` for `HolderPresentationRequestMatchingResult`, and `PresentationResponseParameters.DeviceRetrievalParameters`
    - Add `DeviceRequestCredentialDisclosure`, `IsoDeviceRetrievalQueryMatchingResult`, `IsoDeviceRetrievalCredentialMatch`, and `IsoDeviceRetrievalClaimMatch` for ISO submission and matching details
    - Match every `DocRequest` against stored mdocs, requiring all requested data elements while preserving repeated docTypes and multiple matching credentials; validate explicit submissions and create a single, possibly multi-document `DeviceResponse`
    - Keep direct ISO Device Retrieval responses separate from OpenID4VP `vp_token` responses, and fix JSON round trips for ISO presentation requests
    - Migrate ISO/IEC 18013-7 Annex C holder and iOS pre-request matching from Presentation Exchange to ISO Device Retrieval; replace `IosDcApiMdocPreRequestSummary.toDifInputDescriptors()` with `toDeviceRequest()`
    - Add `Holder.matchPresentationRequestAgainstCredentialStore()` as a protocol-neutral matching entry point and move `CredentialMatchingResult` with its `DCQLMatchingResult`, `IsoDeviceRetrievalMatchingResult`, and deprecated `PresentationExchangeMatchingResult` subtypes from `vck-openid` to `vck`
    - Use correct digest for validating KB JWT of SD-JWT VC
    - Extract format-specific submission resolution, validation, and response creation from `HolderAgent` into an internal presentation response coordinator
    - Deprecate format specific methods in `Holder`, all to be replaced with `matchPresentationRequestAgainstCredentialStore()`: `matchInputDescriptorsAgainstCredentialStoreV2()`, `matchDeviceRetrievalAgainstCredentialStore()`, `evaluateInputDescriptorAgainstCredential()`, `matchDCQLQueryAgainstCredentialStoreV2()`
    - Match non-fully specified COSE algorithms with fully specified ones
    - Reject credential presentations containing any invalid issuer signed items according to ISO 18013-5 9.3.1 Inspection procedure for issuer data authentication
    - Correctly validate credential submissions for DCQL queries
    - Add `VerifierInfo` to `OpenId4VpRequestOptions`
    - Do not accept responses for the same `state` twice for OpenID4VP flows
    - Do not accept responses for the same `externalId` twice for DCAPI flows
    - Supply an ephemeral response encryption key specific to each authentication request in its client metadata, as required by OpenID4VP 1.0, Section 8.3, and OpenID4VC HAIP. Keys are identified by the `kid` of the JWE, and also used as the HPKE recipient key for ISO/IEC 18013-7 Annex C requests, where they are identified by the request's `state`
    - Add `EphemeralEncryptionKeyService` holding these keys in a `MapStore<String, String>`, PKCS#8 PEM encoded, so that applications running several instances can synchronize them, along with the parameter `ephemeralEncryptionKeyService` on `OpenId4VpVerifier` and `DcApiVerifier`. Every key decrypts at most one response
    - Add `DecryptJweWithEphemeralKey`, resolving the decryption key from the `kid` header of the JWE
    - In `OpenId4VpVerifier` and `DcApiVerifier` the `decryptionKeyMaterial` is now nullable and defaults to `null`: it is only advertised in `metadataWithEncryption`, i.e. for client identifier schemes that distribute it out-of-band, which is not conformant to HAIP. `metadata` carries no key to encrypt responses to at all
    - In `OpenId4VpVerifier` and `DcApiVerifier` remove the `decryptJwe` function from the list of constructor arguments
    - Consume the request's nonce when validating an authentication response, regardless of the validation result, i.e. authentication responses are not retryable
    - Support requesting and serving encrypted authorization requests as per OpenID4VP 1.0, Section 5.10
    - Add `jwks`, `request_object_encryption_alg_values_supported` and `request_object_encryption_enc_values_supported` to `OAuth2AuthorizationServerMetadata`
    - Fix decoding of form-encoded parameters whose value is a JSON string, e.g. `wallet_metadata` posted to the request URI endpoint
    - Send `wallet_metadata` and `wallet_nonce` only when fetching the request object with `request_uri_method=post`
    - Terminate request processing if the request object does not carry back the `wallet_nonce` we sent, as required by OpenID4VP 1.0, Section 5.10.1
    - Reject a JAR request whose request object can not be retrieved from `request_uri`, that carries neither `request` nor `request_uri`, or whose request object nests another `request`/`request_uri` (RFC 9101, Section 6.2), with `invalid_request` in `RequestParser`
    - Retain the underlying payload deserialization failure as the cause of `invalid_request` when parsing a structurally valid signed request object
    - In `OpenId4VpHolder` reject requests that are not authorization requests, e.g. RQES signature requests, with `invalid_request` instead of failing with a `ClassCastException` during request validation
    - Pass `requireEncryptedRequests = true` to `OpenId4VpHolder` to reject a plain request object served at a `request_uri` fetched with POST
    - Add `decryptedFrom` to `RequestParametersFrom.Jws` and `RequestParametersFrom.Json`, holding the header of the JWE a request was decrypted from, and `requestWasEncrypted` to `AuthorizationResponsePreparationState`
    - Reject request objects that are not a JWS (and optionally encrypted) per RFC 9101, Section 4
    - Reject request objects that do not carry `typ: oauth-authz-req+jwt` as required by OpenID4VP 1.0, Section 5, also for signed and multi-signed requests over the DC API
    - Deprecate `CreationOptions.RequestByReference` at error level: it serves an unsigned request object by reference, which OpenID4VP 1.0, Section 5.10.1 forbids, instead use `CreationOptions.SignedRequestByReference`
- OpenID for Verifiable Credential Issuance:
    - Preserve credential-offer retrieval failures instead of masking them with a JSON parsing error
    - Rework validation of key attestation statements
    - In `ProofValidator` replace the unreleased `keyAttestationIssuer` with `verifyKeyAttestationSignature` to accept key attestations of trusted wallet providers, e.g. with `VerifyJwsObjectTrustedCertificate`; key attestations are rejected unless a trusted verifier is configured
    - Sign metadata in `CredentialIssuer.signedMetadata()` as per OpenID4VCI 1.0, Section 12.2.3, i.e. with `typ` set to `openidvci-issuer-metadata+jwt` and the claims `sub` and `iat`, added as `subject`, `issuedAt` and `expiration` to `IssuerMetadata`
    - Add `displayProperties` to `CredentialIssuer`, to include them in both `metadata` and `signedMetadata()`
    - Make sure a `nonce` provided by the credential issuer can only be used for one request to the credential endpoint
    - Security fix: encrypt the credential request whenever it carries `credential_response_encryption`, as required by OpenID4VCI 1.0, i.e. *"Credential Request encryption MUST be used if the `credential_response_encryption` parameter is included, to prevent it being substituted by an attacker"*. `WalletEncryptionService` previously sent its response encryption key in a plain request unless request encryption was required by either side, and `CredentialIssuer` accepted such requests
    - In `WalletEncryptionService`, if the issuer publishes no key to encrypt the request with, `credential_response_encryption` is omitted, or the request fails if the issuer requires response encryption
    - Announce a response encryption key specific to each credential request, with a `kid` for the issuer to echo in the JWE header. Replace `WalletEncryptionService.decryptionKeyMaterial` with `ephemeralEncryptionKeyService`, which may hold a `MapStore` to synchronize these keys between the wallet component creating the request and the one receiving the response
    - Bind encrypted credential responses to their originating `CredentialRequest`, reject encryption downgrades and response/request key swaps, and consume a response key only after authenticated decryption. Parsing an encrypted response now requires passing the originating request to `WalletService.parseCredentialResponse`
    - Negotiate credential response `alg` and `enc` strictly against issuer metadata: omit optional encryption when no combination is shared, fail when encryption is required, and reject algorithms the issuer did not advertise
    - `IssuerEncryptionService` advertises `credential_response_encryption` whenever it can encrypt responses, and `credential_request_encryption` whenever it can decrypt requests, instead of only when some encryption is required, so that clients can opt into encryption. Requiring response encryption now also declares `credential_request_encryption.encryption_required`, since the client's key may only be sent in an encrypted request
    - Select the issuer's credential request encryption key by its intended use instead of taking the first key of the set, and use the `alg` of the client's response encryption key for the JWE, as required by OpenID4VCI 1.0
- Signature verification:
    - `VerifyJwsObject` and `VerifyCoseSignature` now only ever use the key material asserted by the JWS header resp. the COSE headers, and make no trust decision
    - Add `VerifyJwsObjectTrusted` and `VerifyCoseSignatureTrusted`, where the supplied keys are the only accepted signers
    - Note that neither builds a certificate path to a trust anchor, they compare public keys
    - In `ValidatorSdJwt.verifyVpSdJwt()` reject presentations whose SD-JWT carries no `cnf`: the key binding JWT used to be verified against a key asserted in its own header in that case, which proves nothing about the holder
    - Delegate ISO mDoc device authentication calculation directly to the holder during OpenID4VP and DCAPI presentation creation
- Trusted issuers:
    - Accept an exactly listed, CA-issued end-entity certificate as a direct credential signer, without requiring it to be self-signed
    - Add `TrustedCertificates`, supplying the certificates of the parties to trust, e.g. extracted from an ETSI trust list with `LoTEFilterService`
    - Add `VerifyJwsObjectTrustedCertificate` and `VerifyCoseSignatureTrustedCertificate`, requiring the certificate transported with a credential to be signed by one of the trusted issuer certificates.
    - The certificate of the trust anchor must be known out-of-band, so no trusted certificate may be transported with the credential, and the signing certificate must not be self-signed.
    - Add a `trustedIssuers` parameter to `VerifierAgent` and `HolderAgent`, which builds validators enforcing it for issuer signatures on SD-JWT, VC-JWS and mdoc credentials.
    - Use `issuerJwsVerifier()` and `issuerCoseVerifier()` to wire it into validators directly, and pass `VerifyJwsObjectTrustedCertificate` as `verifyJwsObjectIntegrity` of `TokenStatusResolverImpl` resp. as `verifyJwsObject` of `ClientAuthenticationService` for status list tokens and client attestations, which are separate trust domains
    - In `VerifyStatusListTokenHAIP` implement the certificate checks. Replace `trustStoreLookup` with `trustedIssuers`, and deprecate the now unused `TrustStoreLookup`.
    - In `VerifyStatusListTokenHAIP` fix the check that the signing certificate must not be self-signed
- Trusted relying parties:
    - Add `RelyingPartyTrust`, a sealed interface with one subtype per client identifier scheme, configuring how a wallet establishes trust in the relying party sending an authorization request, and a `relyingPartyTrust` parameter taking a `Set` of them on `OpenId4VpHolder` and on `OpenId4VpWallet`. Several sources of the same kind form a union, i.e. trust established by any one of them is enough, so e.g. a trust list may sit next to a locally pinned certificate. Passing `null` trusts every relying party, an empty set trusts none
    - `AuthorizationRequestValidator` now verifies the signature of a signed request object, for `JwsCompact` as well as for multi-signed `JwsGeneral` requests.
    - For `x509_san_dns` and `x509_hash`, validate the `x5c` chain against `RelyingPartyTrust.Certificates`
    - Implement the `verifier_attestation` client identifier scheme
    - Enforce the `pre-registered` client identifier scheme against `RelyingPartyTrust.PreRegisteredClients`
    - Requests using a scheme for which no trust material is configured are rejected. This includes `entity_id` and `did`, which are handed to `RelyingPartyTrust.Custom` and rejected when none is configured, so that a relying party cannot bypass the configured trust anchors by naming itself with a scheme this library does not evaluate natively. Only `redirect_uri` is not covered, as it forbids signed requests anyway
    - `RequestParser` no longer verifies anything and lost its `requestObjectJwsVerifier` parameter, so parsing a request is purely parsing. Consequently `RequestParametersSigned.verified` is removed, with the `verified` property of `Jws`, `OpenId4VpDcApiSigned` and `OpenId4VpDcApiMultiSigned` and its serialized form. Stored JSON still carrying `"verified"` deserializes fine, as unknown keys are ignored
    - Add `WrprcValidator`, `WrpacValidator`, `WrpAuthenticationRequestValidator` and `WrpChainValidator` to validate WRPAC and WRPRC during presentation.
    - Verify ISO mdoc `readerAuth`/`readerAuthAll` against the session transcript before accepting a WRPAC from the request. ISO mdoc validation now uses a suspend `WrpAuthenticationRequestValidator.invoke` overload requiring a `SessionTranscript`; `IsoMdocDcApi.validateWrpAuthenticationRequest()` calculates it from the DC API request. Remove the unauthenticated `DeviceRequest.extractCertificateChain()` helper.
    - `DcApiVerifier` signs `readerAuth` of every ISO 18013-7 Annex C document request with its key material, when that has a certificate, transporting the chain of the certificate-based client identifier scheme. Pass the CBOR-encoded WRPRC in the new `OpenId4VpRequestOptions.euWrprc` to set it in the `DocRequestInfo` of every document request.
- Trust List filtering:
    - Replace `LoTEServiceType`/`LoTEFilterCriteria` with `LoteProfile`, a sealed class defining PID, mDL, WRPAC, WALLET, and EAA profiles with built-in matching against scheme type, status approach, community rules URIs, and country code
    - Add support for LoTEs with issuance and revocation certificates
    - Add `LoTEStage`, enumerating the base URLs of the European Commission's development, acceptance, and production trust infrastructure, so that applications can fetch the lists of any stage
    - Replace the hardcoded acceptance URL in `LoteProfile.fetchUrl` with the relative `LoteProfile.fileName`, resolved against a base URL by `LoteProfile.fetchUrl(baseUrl)` or `LoteProfile.fetchUrl(stage)`
    - Replace `LoteProfile.defaultUrls` with `LoteProfile.entries` and `LoteProfile.fetchUrls()`, which take the stages or the base URL to fetch from
    - Add `TrustAnchorProvider` which lets apps supply trust anchors per credential type (vct/doctype) or per `LoteProfile`, for issuers as well as for status list signers (JWT and CWT)
- Form-url-encoded parameters:
    - Preserve opaque string parameters when decoding polymorphic requests, and ignore unknown object parameters before parsing their values as JSON
    - Use `RequestParametersSerializer.decodeFormParameters()` to decode form parameters whose concrete request type is determined by their parameter names
    - Extract the sketch in `SerializerSketch.kt` of `vck-openid` into a documented API in `FormUrlEncoding.kt`, covered by `FormUrlEncodingTest`
    - Move it from `at.asitplus.wallet.lib.oidvci` in `vck-openid` to `at.asitplus.openid` in `openid-data-classes`, next to the parameter classes it encodes, since it is specific to neither issuance nor presentation. The previous declarations remain as deprecated forwarders
    - Rename `Parameters` to `FormParameters`, to disambiguate it from `io.ktor.http.Parameters`
    - Replace `String.decodeFromPostBody()` and `String.decodeFromUrlQuery()`, which were two names for the same thing, with `String.decodeFromFormUrlEncoded()`
    - Add `Url.decodeFromQuery()`, `Url.decodeFromFragment()` and `Url.decodeFromFragmentOrQuery()`, which read the parameters off a URL instead of leaving that to callers
    - Add `T.encodeToFormUrlEncoded()` and `String.toFormParameters()`
    - Deprecate `FormParameters.decodeFromUrlQuery()`: its receiver is already decoded in nearly all call sites, so it decoded percent-encoding a second time and mangled every value containing a percent sign. This fixes parsing credential offers, authentication requests and authentication responses carrying such values
    - Split the payload with `io.ktor.http.parseQueryString()` instead of by hand, which drops names without a value instead of throwing, and reads `+` as a space in URL queries too
- OAuth 2.0:
    - Update implementation of [OAuth 2.0 Attestation-Based Client Authentication](https://www.ietf.org/archive/id/draft-ietf-oauth-attestation-based-client-auth-10.html) to Draft 10 from 2026-07-06
    - Support DPoP combined mode, advertised with `dpop_combined` in `client_attestation_pop_methods_supported` to combine client authentication with DPoP proofs from RFC 9449
    - Support DPoP combined mode on the client side in `OAuth2KtorClient`
    - Add method `attestationChallenge()` to `SimpleAuthorizationService` to deliver challenges for Attestation-Based Client Authentication
    - Support `use_client_attestation` errors and parse challenges from `OAuth-Client-Attestation-Challenge` in `OAuth2KtorClient`
    - Strengthen validation of DPoP proofs from [OAuth 2.0 Demonstrating Proof of Possession (DPoP)](https://datatracker.ietf.org/doc/html/rfc9449)
    - Validate the access token in `SimpleAuthorizationService.getUserInfo()` before returning any user info, i.e. it now behaves the same as `userInfo()`. Previously the token was only parsed, so neither its signature, nor its expiration, nor the DPoP proof were verified
    - Compare scopes as space-delimited values instead of substrings, when issuing access tokens in `SimpleAuthorizationService` and when authorizing credential requests in `CredentialIssuer`
    - Authorize several credential requests with a single JWT access token
    - Add `TokenService.validateAccessToken()`, which validates the access token and resolves the user info stored at issuance
    - Bind client authentication to internal state to prevent client mismatches in subsequent requests
    - Add `dpopKeyMaterial` as explicit constructor argument to `OAuth2KtorClient`
    - Enforce `require_pushed_authorization_requests` in `SimpleAuthorizationService.authorize()` as mandated by [RFC 9126](https://datatracker.ietf.org/doc/html/rfc9126), Section 4
    - Require PKCE with `code_challenge_method=S256` on every authorization request, as mandated by OpenID4VC HAIP, and advertise it in `code_challenge_methods_supported`
    - Make `CodeService.provideCode()` and `CodeService.verifyAndRemove()` suspending functions, and implement `DefaultCodeService` on top of `NonceService`, so codes are stored thread-safely and expire.
    - Keep authorization codes, pre-authorized codes and `issuer_state` values in separate stores in `SimpleAuthorizationService`
    - Make [OAuth 2.0 Token Exchange](https://datatracker.ietf.org/doc/html/rfc8693) opt-in with the new `supportTokenExchange` constructor argument of `SimpleAuthorizationService`, defaulting to `false`, and only advertise the grant in `grant_types_supported` when it is enabled.
    - Add `OAuth2Exception.UnsupportedGrantType` for the `unsupported_grant_type` error of [RFC 6749](https://datatracker.ietf.org/doc/html/rfc6749#section-5.2)
    - Restrict pre-authorized codes to the credential configuration IDs of the offer they belong to, tracked in the new `ClientAuthRequest.configurationIds`.
    - Support OID4VCI transaction codes for the pre-authorized code flow, with the new `transactionCode` parameters of `SimpleAuthorizationService.offerWithPreAuthnForUserForSchemes()` and `providePreAuthorizedCode()`.
    - Return `null` from `CredentialAuthorizationServiceStrategy.filterScope()` when no requested scope is supported to trigger `invalid_scope` error
    - Grant only the scopes the authorization server accepted: `SimpleAuthorizationService` keeps the filtered scope with the authorization code
    - Implement `validScopes()` and `filterScope()` in `QtspAuthorizationServiceStrategy` for the CSC scopes `service` and `credential`, which the delegate `CredentialAuthorizationServiceStrategy` does not know
- Deprecations:
    - Remove code deprecated in 7.0.0, e.g. various `Iso180137AnnexC*` and related classes
    - Deprecate all classes used for Presentation Exchange requests and so on, e.g., `CredentialPresentationRequest.PresentationExchangeRequest` or `PresentationExchangeCredentialDisclosure` or `CredentialPresentation.PresentationExchangePresentation`
    - Deprecate member `invalidItems` in `IsoDocumentParsed`, method `ValidatorMdoc.verifyDocument()` will throw instead of filling invalid items
    - In `ProofValidator` deprecate constructor argument `verifyAttestationProof`, replace with `statusListTokenResolver` and `verifyKeyAttestationSignature`
    - In `NonceChallengeVerifier` deprecate `verifyPresentationSdJwt()`, `verifyPresentationVcJwt()` and `verifyPresentationIsoMdoc()`, which take the challenge from the presentation itself, to be replaced with `consumeChallenge()` and the returned `ChallengeSession`
    - `NonceChallengeVerifier` does not implement `Verifier` and `NonceService` anymore, so a presentation cannot be verified without accounting for the challenge it answers; use the `ChallengeSession` from `consumeChallenge()`, or the properties `verifier` for challenge-free verification and `nonceService` for raw nonce access
    - Deprecate passing `publicKeyLookup` to `VerifyJwsObject` and `VerifyCoseSignature`, callers are rerouted to the trusted variants, use `VerifyJwsObjectTrusted` resp. `VerifyCoseSignatureTrusted` explicitly, or drop the parameter to keep verifying against the asserted key
    - Deprecate `PresentationRequestParameters.calcIsoDeviceSignaturePlain` in favor of computing device signatures automatically via `calcIsoSessionTranscript`
    - Deprecate the `NonceChallengeVerifier.createPresentationRequest()` overload accepting `calcIsoDeviceSignaturePlain`
    - Deprecate `signDeviceAuthDetached` parameter in `buildEncryptedResponse()`, `OpenId4VpHolder`, and `Iso180137AnnexCHolder`, as device authentication signature functions are now managed internally by the holder
    - Deprecate `TrustStoreLookup`, as trusted certificates are not selected per signed object, replaced by `TrustedCertificates`
    - Deprecate `RequestObjectJwsVerifier` and the `requestObjectJwsVerifier` parameter of `OpenId4VpHolder`, superseded by `RelyingPartyTrust`. **It is no longer invoked**: verifying a request object needs to know where to load the relying party's key from, which depends on the client identifier scheme, so it moved to `AuthorizationRequestValidator`. Supplying one now logs a warning and has no effect, so migrate to `relyingPartyTrust` &mdash; `RelyingPartyTrust.PreRegisteredClients` for the pre-registered case, `RelyingPartyTrust.Custom` for schemes this library does not evaluate natively. To be removed in 9.0.0
    - Deprecate `ClientAuthenticationService.verifyClientAttestationJwt`, which never validated the `x5c` it required; pass `VerifyJwsObjectTrustedCertificate` with the trusted wallet provider certificates as `verifyJwsObject` instead
    - Deprecate constructor in `RequestInfo` taking single values for some HTTP headers, replace with constructor taking in all HTTP headers
    - Deprecate constructor parameter `enforceClientAuthentication` in `AttestationBasedClientAuthenticationService` as the new default is `true`. Callers might use a `NoopClientAuthenticationService`
    - Deprecate `TokenService.readUserInfo()`, since it does not prove possession of the key the access token is bound to. Replace with `TokenService.validateAccessToken()`, which validates the access token including the DPoP proof and returns the user info in `ValidatedAccessToken.userInfoExtended`
    - Deprecate constructor parameter `signDpop` in `OAuth2KtorClient`, replace by setting `dpopKeyMaterial`
    - Deprecate `LoTEFilterCriteria` and `LoTEServiceType`, replace by `LoteProfile`
    - Deprecate `LoTEFilterService.extractTrustedCertificates()`, replace by `LoTEFilterService.extractIssuanceCertificates()` and `LoTEFilterService.extractRevocationCertificates()`
- Refactorings:
    - In `MdocInputValidator` and `ValidatorMdoc` replace `verifyCoseSignatureWithKey` with a `VerifyCoseSignatureFun<MobileSecurityObject>`, which resolves the issuer key from the COSE headers itself. Consequently `MdocInputValidator.invoke()` and `ValidatorMdoc.verifyIsoCred()` lose their `issuerKey` parameter, `MdocInputValidationSummary.IntegrityValidationSummary.IntegrityValidationResult` loses its `issuerKey` property, and `IntegrityNotValidated` is removed
    - `ValidatorMdoc.verifyDocument()` no longer extracts the issuer certificate itself, but delegates to `MdocInputValidator` like the credential path does
    - Remove `requestObjectVerified` from `AuthorizationResponsePreparationState`: request verification is enforced in `AuthorizationRequestValidator`, which every holder flow passes through, so the flag had no remaining job. It could never be satisfied for signed DC API requests anyway, since nothing ever set it
    - In ISO data classes like `DeviceResponse`, `DeviceRequest`, `MobileSecurityObject` replace the String `version` with a typed `parsedVersion` from [kotlin-semver](https://github.com/z4kn4fein/kotlin-semver)
    - In ISO data class `MobileSecurityObject` replace the String `digestAlgorithm` with a typed `digest` from Signum
    - In `CredentialToBeIssued.Iso` add a property to specify the digest algorithm to be used in the MSO
    - Add method `getCertificateChain` to class `KeyStoreMaterial`
    - In `NonceChallengeVerifier` add `consumeChallenge()`, which consumes the challenge of the request an authentication response refers to and returns a `NonceChallengeVerifier.ChallengeSession` to verify all presentations of that response with, as used by `OpenId4VpVerifier` and `DcApiVerifier`
    - Add main constructor to `RequestInfo` that takes in all HTTP headers for future extensions to client authentication methods
    - Rename existing `ClientAuthenticationService` to `AttestationBasedClientAuthenticationService` and extract an interface
    - Return the validated token from `validateAccessToken()` in `TokenVerificationService` and `OAuth2AuthorizationServerAdapter` as `ValidatedAccessToken`, and move `validCredentialIdentifiers` from `TokenInfo` to `ValidatedAccessToken`
    - Authorize credential requests in `CredentialIssuer` from the `ValidatedAccessToken`
    - In `EncryptJwe` remove `keyMaterial` as it always relies on ephemeral keys embedded in the JWE header
    - Add `SingleClaimReference` (moved from Valera)
    - Additional Java-Safe APIs for `IssuerMetadata`, `ClaimDescrption`, `StatusIssuer`, `ReferencedTokenStore`
 - Dependencies:
    - Update to [Signum 3.26.0](https://github.com/a-sit-plus/signum/releases/tag/3.26.0) for HPKE support
    - Add `etsi-data-classes` as api dependency to `openid-data-classes`
    - Bouncy Castle 1.86 on the JVM
    - JsonPath4K 4.0.0

Release 7.0.0:
- Credential definitions:
    - Move `CredentialScheme` out of `ConstantIndex`
    - Provide type alias for `CredentialRepresentation`
    - Introduce typed sub-interfaces of `CredentialScheme`: `VcJwtCredentialScheme`, `SdJwtCredentialScheme` and `IsoMdocCredentialScheme`
    - That implies changes to `CredentialToBeIssued`, `IssuedCredential`, `StoreCredentialInput` and methods in `SubjectCredentialStore`
    - In `CredentialScheme` deprecate `claimNames` (list of strings), to be replaced with `claimDescriptions` (set of typed descriptions)
    - In `CredentialScheme` deprecate `schemaUri`, clients should use the identifiers for each credential representation instead
    - In `StoreEntry` deprecate property `scheme` and add suspending function `resolveScheme()` to replace it
    - Add `UnknownCredentialScheme` so that the `scheme` property in several methods and classes is not null
    - Import data classes and data element strings from credentials into this library for [EU PID](https://github.com/a-sit-plus/eu-pid-credential), [EU PID in SD-JWT](https://github.com/a-sit-plus/eu-pid-credential-sdjwt/) and [Mobile Driving Licence](https://github.com/a-sit-plus/mobile-driving-licence-credential/)
    - Document usage of remote metadata retrieval
    - Make JSON and ISO CBOR serializer registration safe for concurrent extension-library initialization
- OpenID for Verifiable Presentations:
    - Compare signed DC API `expected_origins` values to the provided origin as exact strings and add a configurable holder-side origin-scheme allowlist
    - Support non-web Android Digital Credentials API origins starting with `android:apk-key-hash:<hash>` for OpenID4VP; ISO18013-7 mdoc presentations require authority-based origins and reject opaque Android application origins
    - Fix SD-JWT presentation validation for Digital Credentials API responses by checking the key binding JWT audience against the request origin (`origin:<origin>`) instead of the verifier client identifier
    - Fix DCQL matching for credential queries without `claims`: selectively disclosable credentials now return an explicit mandatory-claims-only result, while non-selectively disclosable credentials still return all claims
    - Fix disclosure of SD-JWT claims from foreign issuers: match disclosure digests against the originally serialized disclosures instead of re-serializing them, since digests are computed over the exact bytes (RFC 9901, section 4.2.3), e.g. failing for disclosures serialized with whitespace
    - Extend `DCQLCredentialQueryMatchingResult` by case `AllMandatoryClaimsMatchingResult`
    - Consolidate interface of `OpenId4VpVerifier`: All clients should use `createAuthnRequest()`, so we deprecate methods `submitAuthnRequest()` or `createAuthnRequestAsSignedRequestObject()`
    - Extract `DcApiVerifier` as a pendant to `OpenId4VpVerifier` which handles DCAPI requests only, deprecating `Iso180137AnnexCVerifier`
    - Move `CreationOptions` and `CreatedRequest` to upper level (`at.asitplus.wallet.lib.openid`) instead of nesting in `OpenId4VpVerifier`
- Digital Credentials API:
    - Add `DcApiHolder` as the unified wallet-side entry point for OpenID4VP and ISO/IEC 18013-7 Annex C requests received through the Digital Credentials API
    - Add platform response codecs for Android JSON and iOS ISO/IEC 18013-7 Annex C bytes without introducing platform dependencies
    - Add request-option conversion helpers that combine a selected DC API protocol with trusted platform metadata into `RequestParametersFrom.DcApiRequest`
    - Add the iOS-specific `IosDcApiMdocPreRequestSummary` model for pre-request credential matching and consistency checks against the full Annex C request
    - BREAKING: Remove the `origin` property from Digital Credentials API response models
- Verifier:
    - Add `NonceChallengeVerifier`, a thin `Verifier` wrapper that creates presentation challenges from a `NonceService` and verifies SD-JWT/VC-JWT presentations against the embedded challenge
    - Move OpenID4VP request nonce handling out of `VerifierAgent` and consume nonces after successful response validation to prevent replay
    - Deprecate abstract base class `AbstractMdocVerifier`
    - Extract `MdocDeviceSignatureVerifier` from `AbstractMdocVerifier`
    - Extract `VpTokenValidator` from common code in `OpenId4VpVerifier` and `DcApiVerifier`
- OpenID for Verifiable Credential Issuance:
    - Wallet does not send any proofs when the issuer doesn't [support any proof types](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4-2.11.2.5.1)
    - Update Wallet Instance Attestation and Key Attestation to [EUDI Wallet TS3 1.5.2](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/main/docs/technical-specifications/ts3-wallet-unit-attestation.md) from 2026-05-26
    - In `IssuerAgent` introduce constructor parameter `statusListAgent` to decouple creation of status elements from issuing credentials
    - Rework `IssuerCredentialStore` by moving some functionality to `ReferencedTokenStore`
    - Status claims for identifier lists from ISO 18013-5 contain the certificate of the status list issuer
- JVM interoperability:
    - Add `@JvmOverloads` to public API constructors with default parameters across the published modules
    - Provide methods to use non-negative `Long` values for status list indices and accompanying API
    - Preserve RFC 3986 port and IPvFuture syntax without artificial `ULong` limits
- Refactorings:
    - `OpenId4VpHolder.getMatchingCredentials()` returns `KmmResult` instead of `Result`
    - In `SdJwtInputValidationResult` transport error during integrity validation in `integrityValidationResult` instead of `isIntegrityGood`
    - `vck-openid-ktor` HTTP clients throw `HttpErrorResponseException` for non-success responses, preserving OAuth errors, RFC 9457 problem details, and the raw response body
    - Add `ClaimToBeIssued(OpenId4VciClaimsPathPointer, value)` shorthand and Java-safe `ClaimToBeIssued.fromPath(List<String>, value)` for creating nested claims from string path segments.
- Trust Evaluation:
    - Add `LoTEFilterService` for extracting trust list certificates from `LoTE` based on `ServiceTypeIdentifier`
    - Add signature and time validity checks of certificate against the trust list
    - Add JAdES B-B validation (Used when fetching LoTE)
    - Add `issuer` property in `StoreEntry`, for evaluation of trust against trust list
 - Deprecations:
    - Remove code deprecated in 6.0.0, e.g. various `DCAPIWallet*` and related classes, `vckJsonSerializer`
    - In `OpenId4VpWallet` deprecate `sendAuthnErrorResponse()` with parameter of type `RequestParametersFrom`, use parameter of type `AuthorizationResponsePreparationState` instead
 - Dependencies:
    - Update to [Signum 3.24.0](https://github.com/a-sit-plus/signum/releases/tag/3.24.0) for HPKE support

Release 6.0.0:
 - JWS:
   - BREAKING: Replace `JwsSigned` with `JwsCompact` and `JwsCompactTyped` in signing, verification, OpenID request/response, OAuth 2.0 DPoP/client attestation, OID4VCI proof, JWT VC, status list JWT, and SD-JWT APIs
   - BREAKING: Refactor `RequestParametersFromSigned.jwsSigned` from `JwsSigned` to `JWS` to allow multisigned use-cases
   - Remove `JwsSignedSerializer`, use `JwsCompactStringSerializer`
 - SD-JWT:
   - BREAKING CHANGE: Removed dot-notation shorthand for nested claims in `ClaimToBeIssued`. Claims with dots in their names (e.g. `address.region`) are now issued as flat claims with a literal dot in the key. Use a `Collection<ClaimToBeIssued>` in `value` to create nested structures.
   - Change: `String.toDigest()` annotated with `@Throws`
   - Change: `Digest.toIanaName()` annotated with `@Throws`
   - Change: `SdJwtDecoded` throws if payload is not a valid `JsonObject`
   - Change: `SdJwtSigned` now stores the issuer JWS as `JwsCompact` and key binding JWS as `JwsCompactTyped<KeyBindingJws>`
   - Deprecate `SdJwtSigned.getPayloadAsVerifiableCredentialSdJwt()` and `SdJwtSigned.getPayloadAsJsonObject()`, use `SdJwtSigned.jws.getPayload<...>()`
 - OpenID for Verifiable Presentations:
   - BREAKING: Integrate DC API request wrappers into `RequestParametersFrom` as `OpenId4VpDcApiUnsigned`, `OpenId4VpDcApiSigned`, `OpenId4VpDcApiMultiSigned`, and `IsoMdocDcApi`; DC API metadata such as `protocol`, `credentialIds`, `callingPackageName`, and `dcApiCallingOrigin` is now represented directly on `RequestParametersFrom.DcApiRequest`
   - Change: Signed and multisigned DC API requests are now rejected unless `expected_origins` is set, as required by OpenID4VP for signed requests over the Digital Credentials API
   - Fix: Unsigned DC API requests are no longer rejected when a `client_id` is present; per [OpenID4VP](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#name-request) the Wallet MUST ignore any `client_id` parameter in an unsigned request
   - Add `attributePaths` and `optionalAttributePaths` to `RequestOptionsCredential` for requesting literal claim names containing dots with `DCQLClaimsPathPointer`, while keeping the deprecated string attributes as nested dot-notation shorthand. ISO mdoc requests also accept explicit namespace/name paths and prefix single claim names with the credential scheme namespace.
   - Change: `RequestInfo.dpop`/`RequestInfo.clientAttestation`/`RequestInfo.clientAttestationDpop` now `JwsCompactTyped` instead of `String`
   - Change: `BuildDPoPHeader`/`BuildClientAttestationJwt`/`BuildClientAttestationPoPJwt` objects now return `JwsCompactTyped` instead of `String`
   - Change `JarRequestParameter.clientId` from optional to mandatory to enforce RFC9101 definition.
 - Digital Credentials API:
   - Deprecate `DCAPIWalletRequest` in favor of `RequestParametersFrom.DcApiRequest`; compatibility type aliases are provided for the old wallet request names
   - BREAKING: Refactor `DigitalCredentialGetRequest.OpenId4Vp`
     - Renamed `request` to `data` to reflect serial name
     - Introduced `SignedDataElement` `MultiSignedDataElement` wrapper to keep serialization shape
 - OpenID for Verifiable Credential Issuance:
   - Update Wallet Instance Attestation and Key Attestation to [EUDI Wallet TS3](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/main/docs/technical-specifications/ts3-wallet-unit-attestation.md) from 2026-05-08
   - Add `WalletService.KeyAttestationInput`
   - Add `OAuth2KtorClient.LoadInstanceAttestationInput`
   - Update `loadInstanceAttestation` and `loadKeyAttestation` to use input parameter
   - JWT proof creation only loads/attaches a key attestation when issuer metadata requires it
   - Reject Wallet Instance Attestations, attestation proofs, JWT proofs, and Key Attestations that use signing algorithms outside the TS3 ES256/ES384/ES512 set
   - Change: Add typed subclasses for `SupportedCredentialFormat` for every credential representation
   - Change: In `SupportedCredentialFormat` replace `List<String>` with `OpenId4VciClaimsPathPointer` for claim definitions
 - Deprecations:
   - Remove code deprecated in 5.12.0, e.g. `CredentialSubject` as base class for JWT VC
   - Deprecate `vckJsonSerializer`, should be replaced with `joseCompliantSerializer` (Signum)
   - Deprecate `signDpop` in `OAuth2KtorClient` because DPoP need same key as instance attestation [EUDI Wallet TS3](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/main/docs/technical-specifications/ts3-wallet-unit-attestation.md)
 - New modules:
   - `etsi-data-classes` implements list of trusted entities from [ETSI TS 119 602](https://www.etsi.org/deliver/etsi_ts/119600_119699/119602/01.01.01_60/ts_119602v010101p.pdf)
   - `sd-jwt-type-metadata` implements SD-JWT VC Type Metadata from [draft-ietf-oauth-sd-jwt-vc-16](https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/):
     - `SdJwtTypeMetadataDocument`: stores and verifies raw document bytes for W3C SRI integrity checks (integrity is computed over the original response bytes, not re-serialized JSON)
     - `KtorSdJwtTypeMetadataDocumentRetriever`: HTTP retrieval with two-tier caching (static/indefinite for integrity-pinned documents; Cache-Control–based TTL otherwise); integrity-pinned lookups bypass the dynamic cache and vice versa; integrity and `vct` are validated before a fetched document enters the static cache
     - `DelegatingSdJwtTypeMetadataDocumentResolver`: resolves full inheritance chains, merging display and claim metadata from all ancestors
   - `rfc3986-uri-syntax` implements [RFC 3986 URI Syntax](https://datatracker.ietf.org/doc/html/rfc3986)
 - Dependencies:
   - Update to [Signum 3.23.0](https://github.com/a-sit-plus/signum/releases/tag/3.23.0)
   - Update to [Supreme 0.14.0](https://github.com/a-sit-plus/signum/pull/451)
   - Update to Ktor 3.5.0
   - Update Bouncy Castle 1.84
   - Update to `kotlinx.coroutines` 1.11.0
 - Matrix testing

Release 5.12.0:
 - W3C JWT VC:
   - Presentation validation: Now verifies that the subject field contains the VP issuer's public key (VC holder's public key).
   - Replaced `CredentialSubject` abstract class with `JsonElement` for W3C VC `credentialSubject` field. Polymorphic deserialization using `type` discriminator is unreliable since W3C Data Model Spec 1.1 doesn't guarantee this field's presence.
   - Deprecate `LibraryInitializer.registerExtensionLibrary` overloads that take a `SerializersModule`; use the overloads without it.
 - Digital Credentials API:
   - Add issuance data classes: `CredentialCreationOptions`, `DigitalCredentialCreationOptions`, `DigitalCredentialCreateRequest`, `DigitalCredentialOfferReturn`, and `DigitalCredentialOfferReturnData`. These classes are based on a preliminary specification and are subject to change.
   - Add `CredentialRequestOptions.create()` method which automatically sets `mediation` to required and takes the list of requests, make the default constructor private.
   - Change: `DCAPIWalletRequest` now exposes and serializes `credentialIds`; deprecated single-ID constructors keep the old call shape available.
 - ISO mdoc:
   - Preserve `Document.errors` in parsed ISO document results instead of failing validation
   - Add data classes from ISO/IEC 18013-5 from 2026 update
   - BREAKING Change: Return type of `Iso180137AnnexCVerifier.validateResponse` from `Iso180137AnnexCResponseResult` to reworked `KmmResult<Iso180137AnnexCVerifiedPresentationResult>`
 - OpenID for Verifiable Presentations:
   - Change: Executing unsatisfiable DCQL queries no longer throws on matching, only on submission.
   - Change: `Holder.matchInputDescriptorsAgainstCredentialStoreV2` now accepts `filterByIds: Collection<String>?` for multi-credential DC API selections.
   - Change: Update DCQLClaimsQuery and DCQLCredentialQuery to OpenID4VP 1.0
   - Change: Do not fail when only matching credentials without submitting a presentation
   - Allow issuance and verification of `IdentifierList` Revocation Mechanism
   - Change: Don't send response on user-initiated signature cancellation
   - BREAKING CHANGE: The result type from `verifyAuthnResponse`, `AuthnResponseResult` has been reworked to a data class
   - DCQL: Add custom credential types and proper satisfaction evaluation
   - Add: DCQL submission requirements validation
   - Add `VerifierMetadataMode` for `OpenId4VpRequestOptions` to provide them out-of-band when necessary, e.g. for Age Verification
 - OpenID for Verifiable Credential Issuance:
   - Moved the class `RefreshTokenInfo` from `OpenId4VciClient` to `SubjectCredentialStore.kt` and renamed it to `CredentialRenewalInfo` to better describe its role in the renewal process.
     Kept `RefreshTokenInfo` in the original package for backward compatibility
   - Added `CredentialRenewalInfo` to `SubjectCredentialStore.StoreEntry`
   - Added support for refresh tokens in BearerTokenService
   - Change: When no cryptographic holder binding is required, present raw W3C Verifiable Credentials
   - Change: When no cryptographic holder binding is required and no holder binding is available in SdJwt credentials, still accept those credentials
   - Change: OpenId4VPRequestOptions now transports a presentation request directly instead of credentials and presentation mechanism
   - Change: Return type of `Verifier.verifyPresentationSdJwt` from `VerifyPresentationResult` to `KmmResult<VerifyPresentationResult.SuccessSdJwt>`
   - Change: Return type of `Verifier.verifyPresentationVcJwt` from `VerifyPresentationResult` to `KmmResult<VerifyPresentationResult.Success>`
   - Change: Return type of `Verifier.verifyPresentationIsoMdoc` from `VerifyPresentationResult` to `KmmResult<VerifyPresentationResult.SuccessIso>`
   - Add: `Verifier.verifyUnsignedVcJws`
   - Add: `AuthnResponseResult.SuccessUnsigned`
   - Add: `CreatePresentationResult.VcJws`
   - Rename: `CreatePresentationResult.Signed` to `CreatePresentationResult.VpJws`
   - Add method `loadUnitAttestationPop` to `WalletService`
   - Add data class `LoadUnitAttestationPopInput` to `WalletService`
   - Deprecate `OAuth2KtorClient` methods `loadClientAttestationJwt` and `signClientAttestationPop`, point to `loadInstanceAttestation` and `loadInstanceAttestationPop`
   - Deprecate `WalletService` method `loadKeyAttestation`, point to `loadUnitAttestationPop`
   - Change method `ProofValidator.verifyAttestationProof` to suspend
   - Add member `statusListTokenResolver` to `CredentialIssuer`
   - Add member `preferredTtl` to `KeyAttestationRequired`
 - OAuth 2.0:
   - In `SimpleAuthorizationService` implement [JWT Response for OAuth Token Introspection](https://datatracker.ietf.org/doc/html/rfc9701/)
   - In `SimpleAuthorizationService` deprecate `credentialOffer*` methods to prevent configuration identifier mismatches
   - In `SimpleAuthorizationService` add `offer*` methods to take pairs of credential schemes and representations
 - SD-JWT:
   - Fix presentation of nested claims with the last name segment being present in structures with different names (e.g. `country` in `place_of_birth` and `address`)
 - Dependencies:
   - Update to [Signum 3.21.0](https://github.com/a-sit-plus/signum/releases/tag/3.21.0) fixing CBOR parsing and tolerating cursed X.509 certificate encodings
   - Remove code elements deprecated in 5.11.0
