# Limitations

What VC-K leaves to your application or does not implement yet: parts of the W3C VC Data Model, DID resolution, full
X.509 path validation, verification of zero-knowledge proofs, and the platform side of the Digital Credentials API.
{ .vck-lead }

W3C Verifiable Credentials
:   Several parts of the W3C VC Data Model are not implemented, in particular everything around resolving cryptographic
    key material. JSON-LD is not supported. For new work, use SD-JWT VC or ISO mdoc: the EUDI Wallet ecosystem is built
    on them.

DIDs and ledgers
:   Anything related to ledgers, such as resolving DID documents, is out of scope. A VC-JWT is bound to a key only
    through a `did:key` in its `sub`.

Certificate path validation
:   Trust in a certificate is evaluated by walking the chain that comes with the artifact, without RFC 5280 path
    building, without checking `pathLenConstraint` or `keyUsage`, and without certificate revocation (CRL, OCSP). If
    you need these checks, run them in your application before you accept a result.

Zero-knowledge proof verification
:   ISO mdoc zero-knowledge proof verification is not implemented. A verifier validates a zero-knowledge mdoc
    presentation like a plain mdoc, and does not verify its proof. Wallets can generate proofs with a registered
    backend; see [Zero-Knowledge Proofs](../guides/zkp.md).

Platform integration for the Digital Credentials API
:   VC-K contains no Android or Apple framework code for the Digital Credentials API: registering with the operating
    system, the activity or extension lifecycle, and converting Android `Bundle`s belong to the wallet application. The
    Swift package only adapts keys and certificates (`SecKey`, `SecCertificate`).

!!! warning "The live playground is a demonstrator"
    The [live playground](../playground.md) shows what VC-K can do. Its services and apps are technology demonstrators
    without guarantees of correctness or availability. Do not build production systems on them.
