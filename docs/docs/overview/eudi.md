# EUDI Wallet Compatibility

VC-K implements the credential formats, protocols and trust model of the EUDI Architecture and Reference Framework
(ARF). Our wallet, issuer and relying party, built on it, passed more of the European Commission's interoperability
tests than any other stack at both EUDI Wallets Launchpad events.
{ .vck-lead }

## What VC-K Covers

Credential formats and protocols
:   SD-JWT VC and ISO mdoc, issued over OpenID4VCI and presented over OpenID4VP, ISO/IEC 18013-5 and 18013-7, and the
    Digital Credentials API, as the [ARF]({{ config.extra.links.eudi_arf }}) requires. [Supported Standards](standards.md)
    lists the details.

Trust and registration
:   Lists of Trusted Entities (ETSI TS 119 602), access and registration certificates of relying parties and credential
    issuers (ETSI TS 119 475), and Token Status Lists, validated as the EUDI Wallet ecosystem defines them.

Wallet attestations
:   Wallet instance attestations for client authentication and key attestations for proofs of possession, as a wallet
    provider issues them.

Credentials
:   `vck` ships the definitions of the EU PID (as SD-JWT VC and ISO mdoc) and the mobile driving licence. Further
    credentials, such as those proposed by the POTENTIAL large-scale pilot, are in our
    [credentials collection]({{ config.extra.links.credentials_collection }}).

## Interoperability

EUDI Wallets Launchpad 2026
:   October 2026, Brussels. With VC-K as their base, our wallet, issuer and relying party passed more of
    the [Launchpad 2026](https://ec.europa.eu/digital-building-blocks/sites/spaces/EUDIGITALIDENTITYWALLET/pages/973932074/Launchpad+about+2026)
    test cases than any other stack, and received an award for it. The issuing service and relying party of the [live playground](../playground.md) implement the
    [Launchpad 2026 test cases]({{ config.extra.links.eudi_launchpad_2026 }}), so you can run them yourself.

EUDI Wallets Launchpad 2025
:   December 2025, Brussels. At the European Commission's
    [first interoperability testing event](https://ec.europa.eu/digital-building-blocks/sites/spaces/EUDIGITALIDENTITYWALLET/pages/924975727/EUDI+Wallets+Launchpad)
    for Member State wallets, our wallet, issuer and relying party, all built on VC-K, passed more test cases
    than any other stack, and received an award for it.

POTENTIAL interop events
:   In the events of the [POTENTIAL]({{ config.extra.links.potential }}) large-scale pilot, VC-K has been tested with
    several wallet implementations, issuer systems and verifier platforms in exchanges of credentials between vendors.

## Trusted Entities on the eIDAS Dashboard

The certificates of our playground's issuer and relying party are listed on the
[eIDAS dashboard]({{ config.extra.links.eidas_dashboard }}) of the European Commission (development environment).
Valera, our wallet app, checks issuers, relying parties and credentials against the dashboard's List of Trusted
Entities and asks the user to confirm any deviation. VC-K filters such lists with `LoTEFilterService`.
