---
title: VC-K
template: home.html
hide:
  - navigation
  - toc
---

<!--
  The landing page is an identity document: security paper, a foil strip with the logo, a data page with a
  machine-readable zone, postage stamps, a section under UV light, and visa stamps. Everything decorative (MRZ,
  document number, microprint, stamp values, logos on the visa stamps) is generated content in landing.css, which
  overrides/home.html loads for this page only.
-->

# ![VC-K](assets/images/vck-mark.webp){ width="525" height="109" }

<div class="vck-data-page" markdown>

## KMP Verifiable Credentials, built for the EU Digital Identity Wallet.

<div class="vck-data-page__grid" markdown>

<div class="vck-photo" role="img" aria-label="Portrait of the holder, wearing sunglasses"><span class="vck-photo__holo" aria-hidden="true"></span></div>

<div class="vck-fields" markdown>

Name
:   VC-K

Credential formats
:   SD-JWT VC · ISO mdoc/mDL · W3C VC

Protocols
:   OpenID4VCI 1.0 · OpenID4VP 1.0 · HAIP · DC API

Platforms
:   JVM · Android · iOS

Date of Inception
:   17 FEB 2023

Issuing authority
:   A-SIT Plus GmbH

Licence
:   Apache 2.0

</div>

</div>

<div class="vck-data-page__text" markdown>

One library for wallets, verifiers and issuers. VC-K issues, holds, presents and validates verifiable credentials on the
JVM, Android and iOS. Our own wallet, issuing service and relying party are built on it. At both EUDI Wallets Launchpad
events, they passed more interoperability tests than any other stack.

[Read the manual](overview/index.md){ .md-button .md-button--primary }
[Try the live wallet](playground.md){ .md-button }

</div>

</div>

<section class="vck-section vck-uv" markdown>
<div class="vck-uv__sheen" aria-hidden="true"></div>

## Enlightening

Step by step guides, with tested examples taken from production.
{ .vck-uv__lead }

<div class="vck-uv__steps" markdown>

1. ### Issue

    Run an OpenID4VCI credential issuer with proofs, key attestations and status lists.

    [Issuer guide](guides/issuer.md)

2. ### Hold

    Receive credentials through OpenID4VCI and keep them bound to the holder's keys.

    [Wallet guide](guides/wallet.md)

3. ### Present

    Answer OpenID4VP and DC API requests, remotely or in proximity.

    [Presenting](guides/wallet.md#present-credentials-with-openid4vp)

4. ### Verify

    Request presentations with DCQL and validate them against trust lists.

    [Verifier guide](guides/verifier.md)

</div>

</section>

<section class="vck-section" markdown>

## Built with VC-K

Everything on the [live playground](playground.md) runs on VC-K. Try it with your phone, or read the code.

<div class="vck-visas" markdown>

- ### Valera

    The wallet app for Android and iOS.

    [Repository]({{ config.extra.links.valera_repo }}) · [Google Play]({{ config.extra.links.valera_play }}) · [TestFlight]({{ config.extra.links.valera_testflight }})

- ### Issuing Service

    Issues PID, mDL and more over OpenID4VCI.

    [Repository]({{ config.extra.links.issuer_repo }}) · [Live service]({{ config.extra.links.issuer_live }})

- ### Relying Party

    Requests and verifies presentations over OpenID4VP.

    [Repository]({{ config.extra.links.rp_repo }}) · [Live service]({{ config.extra.links.rp_live }})

- ### Wallet Provider

    Attests wallet instances and their keys.

    [Repository]({{ config.extra.links.wallet_provider_repo }}) · [Playground]({{ config.extra.links.playground }})

</div>

</section>

<section class="vck-section" markdown>

## Also in the Manual

<div class="vck-stamps" markdown>

- ### Supported Standards

    What VC-K implements of each format, protocol and profile, with links to the specifications.

    [Standards](overview/standards.md)

- ### Interoperability

    The ARF's formats, protocols and trust model, and the interoperability events VC-K was tested at.

    [Compatibility](overview/eudi.md)

- ### Swift Package

    iOS apps add VC-K as a Swift package, without a Kotlin toolchain.

    [iOS and Swift](guides/ios.md)

</div>

</section>

<section class="vck-funding" markdown>

![EU flag](assets/images/eu.svg){ width="120" }

This project has received funding from the European Union's Horizon 2020 research and innovation programme under grant
agreement No 959072.

Co-funded by the European Union: this project has received funding from the European Union's
[Digital Europe Programme (DIGITAL)](https://digital-strategy.ec.europa.eu/en/activities/digital-programme),
Project 101102655 — POTENTIAL.

</section>
