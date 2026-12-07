package at.asitplus.wallet.lib.agent

import at.asitplus.catching
import at.asitplus.openid.OidcUserInfo
import at.asitplus.openid.OidcUserInfoExtended
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.data.AtomicAttribute2023
import at.asitplus.wallet.lib.data.ConstantIndex
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation
import at.asitplus.wallet.lib.data.toJsonElement
import at.asitplus.wallet.lib.validation.CheckOutcome
import at.asitplus.wallet.lib.validation.CredentialChecks
import at.asitplus.wallet.lib.validation.CredentialValidationContext
import at.asitplus.wallet.lib.validation.Issuance
import at.asitplus.wallet.lib.validation.HolderBindingPolicy
import at.asitplus.wallet.lib.validation.ValidationDecision.ACCEPTED
import at.asitplus.wallet.lib.validation.ValidationDecision.REJECTED
import at.asitplus.wallet.lib.validation.input
import at.asitplus.wallet.lib.validation.issuance
import at.asitplus.wallet.lib.validation.scheme
import at.asitplus.wallet.lib.validation.strictPolicy
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days

val HolderAgentProofKeysTest by matrixSuite {

    listOf(CredentialRepresentation.PLAIN_JWT, CredentialRepresentation.SD_JWT, CredentialRepresentation.ISO_MDOC)
        .withHolderKeyTypes()
        .asData(nameFn = { "${it.first}, ${it.second}" }) - { (representation, holderKeyType) ->

            "a credential bound to one of the proof keys is stored by a holder with a resolver" {
                val issuance = issuance(holderKeyType)
                val otherKey = EphemeralKeyWithoutCert()
                val holder = HolderAgent(
                    holderKeyResolver = resolverOf(issuance.holderKey, otherKey),
                    credentialValidator = issuance.validator(),
                )

                val prepared = holder.prepareCredentialStorageBoundTo(
                    input = issuance.issue(representation).input(),
                    scheme = scheme,
                    policy = strictPolicy,
                    expectedHolderKeys = setOf(otherKey.publicKey, issuance.holderKey.publicKey),
                ).getOrThrow()

                prepared.validation.report.decision shouldBe ACCEPTED
                prepared.holderKey shouldBe issuance.holderKey.publicKey
                holder.storeAccepted(prepared).getOrThrow().storedEntry.shouldNotBeNull()
                holder.getCredentials().shouldNotBeNull().shouldHaveSize(1)
            }

            "a credential bound to no proof key is rejected and can't be stored" {
                val issuance = issuance(holderKeyType)
                val otherKey = EphemeralKeyWithoutCert()
                val holder = HolderAgent(
                    holderKeyResolver = resolverOf(issuance.holderKey, otherKey),
                    credentialValidator = issuance.validator(),
                )

                val prepared = holder.prepareCredentialStorageBoundTo(
                    input = issuance.issue(representation).input(),
                    scheme = scheme,
                    policy = strictPolicy,
                    expectedHolderKeys = setOf(otherKey.publicKey),
                ).getOrThrow()

                prepared.validation.report.checks.shouldBeInstanceOf<CredentialChecks>().holderBinding
                    .shouldBeInstanceOf<CheckOutcome.Failed>()
                holder.storeAccepted(prepared).getOrThrow().storedEntry.shouldBeNull()
                holder.storeAfterUserConsent(prepared).isFailure shouldBe true
                holder.getCredentials().shouldNotBeNull().shouldBeEmpty()
            }

            "without expected keys, the holder binding of a holder with a resolver is blocked" {
                val issuance = issuance(holderKeyType)
                val holder = HolderAgent(
                    holderKeyResolver = resolverOf(issuance.holderKey),
                    credentialValidator = issuance.validator(),
                )

                val prepared = holder.prepareCredentialStorageBoundTo(
                    input = issuance.issue(representation).input(),
                    scheme = scheme,
                    policy = strictPolicy,
                    expectedHolderKeys = emptySet(),
                ).getOrThrow()

                prepared.validation.report.checks.shouldBeInstanceOf<CredentialChecks>().holderBinding
                    .shouldBeInstanceOf<CheckOutcome.Blocked>()
                holder.storeAccepted(prepared).getOrThrow().storedEntry.shouldBeNull()
            }

            "a holder with a resolver fails to prepare a credential without being told the expected keys" {
                val issuance = issuance(holderKeyType)
                val holder = HolderAgent(
                    holderKeyResolver = resolverOf(issuance.holderKey),
                    credentialValidator = issuance.validator(),
                )

                @Suppress("DEPRECATION") // tests the deprecated prepareCredentialStorage without expected keys
                holder.prepareCredentialStorage(issuance.issue(representation).input(), scheme, strictPolicy)
                    .exceptionOrNull().shouldBeInstanceOf<IllegalStateException>()
            }

            "a holder with a resolver needs no expected keys for a credential that must not be bound" {
                val issuance = issuance(holderKeyType)
                val holder = HolderAgent(
                    holderKeyResolver = resolverOf(issuance.holderKey),
                    credentialValidator = issuance.validator(),
                )

                // Does not fail for lack of keys; the credential is bound, so its binding is rejected
                @Suppress("DEPRECATION") // tests the RequireNoKey path of the deprecated prepareCredentialStorage
                val prepared = holder.prepareCredentialStorage(
                    input = issuance.issue(representation).input(),
                    scheme = scheme,
                    policy = strictPolicy.copy(holderBinding = HolderBindingPolicy.RequireNoKey),
                ).getOrThrow()

                prepared.validation.report.checks.shouldBeInstanceOf<CredentialChecks>().holderBinding
                    .shouldBeInstanceOf<CheckOutcome.Failed>()
            }

            "without proof keys, a holder with one key expects that key, as before" {
                val issuance = issuance(holderKeyType)
                @Suppress("DEPRECATION") // tests the single-key default of the deprecated constructor
                val holder = HolderAgent(issuance.holderKey, credentialValidator = issuance.validator())

                @Suppress("DEPRECATION") // tests the single-key default of the deprecated prepareCredentialStorage
                val prepared = holder.prepareCredentialStorage(issuance.issue(representation).input(), scheme, strictPolicy)
                    .getOrThrow()

                prepared.validation.report.decision shouldBe ACCEPTED
                holder.storeAccepted(prepared).getOrThrow().storedEntry.shouldNotBeNull()
            }

            "a credential to store is bound to one of the expected keys of a holder with a resolver" {
                val issuance = issuance(holderKeyType)
                val otherKey = EphemeralKeyWithoutCert()
                val holder = HolderAgent(
                    holderKeyResolver = resolverOf(issuance.holderKey, otherKey),
                    credentialValidator = issuance.validator(),
                )
                val credential = issuance.issue(representation).toStoreCredentialInput()

                val stored = holder.storeCredentialBoundTo(
                    credential = credential,
                    policy = strictPolicy,
                    expectedHolderKeys = setOf(otherKey.publicKey, issuance.holderKey.publicKey),
                ).getOrThrow()

                stored.validation.report.decision shouldBe ACCEPTED
                stored.storedEntry.shouldNotBeNull()
                holder.getCredentials().shouldNotBeNull().shouldHaveSize(1)
            }

            "a credential to store that is bound to no expected key is rejected by a holder with a resolver" {
                val issuance = issuance(holderKeyType)
                val otherKey = EphemeralKeyWithoutCert()
                val holder = HolderAgent(
                    holderKeyResolver = resolverOf(issuance.holderKey, otherKey),
                    credentialValidator = issuance.validator(),
                )
                val credential = issuance.issue(representation).toStoreCredentialInput()

                val prepared = holder.prepareCredentialStorageBoundTo(
                    credential = credential,
                    policy = strictPolicy,
                    expectedHolderKeys = setOf(otherKey.publicKey),
                ).getOrThrow()

                prepared.validation.report.checks.shouldBeInstanceOf<CredentialChecks>().holderBinding
                    .shouldBeInstanceOf<CheckOutcome.Failed>()
                holder.storeAccepted(prepared).getOrThrow().storedEntry.shouldBeNull()
                holder.getCredentials().shouldNotBeNull().shouldBeEmpty()
            }

            "a credential to store without expected keys fails for a holder with a resolver" {
                val issuance = issuance(holderKeyType)
                val holder = HolderAgent(
                    holderKeyResolver = resolverOf(issuance.holderKey),
                    credentialValidator = issuance.validator(),
                )
                val credential = issuance.issue(representation).toStoreCredentialInput()

                @Suppress("DEPRECATION") // tests the deprecated storeCredentialWithReport without expected keys
                holder.storeCredentialWithReport(credential, strictPolicy)
                    .exceptionOrNull().shouldBeInstanceOf<IllegalStateException>()
                @Suppress("DEPRECATION") // tests the deprecated storeCredential without expected keys
                holder.storeCredential(credential).exceptionOrNull().shouldBeInstanceOf<IllegalStateException>()
                holder.storeCredentialBoundTo(credential, strictPolicy, expectedHolderKeys = emptySet()).getOrThrow()
                    .storedEntry.shouldBeNull()
                holder.getCredentials().shouldNotBeNull().shouldBeEmpty()
            }

            "a credential whose key has been deleted since its preparation is not stored" {
                val issuance = issuance(holderKeyType)
                var known = true
                val holder = HolderAgent(
                    holderKeyResolver = HolderKeyResolver { bound ->
                        catching {
                            check(known) { "Deleted" }
                            issuance.holderKey.also { require(it.publicKey == bound) }
                        }
                    },
                    credentialValidator = issuance.validator(),
                )
                val prepared = holder.prepareCredentialStorageBoundTo(
                    input = issuance.issue(representation).input(),
                    scheme = scheme,
                    policy = strictPolicy,
                    expectedHolderKeys = setOf(issuance.holderKey.publicKey),
                ).getOrThrow()

                known = false

                holder.storeAccepted(prepared).isFailure shouldBe true
                holder.getCredentials().shouldNotBeNull().shouldBeEmpty()
            }
        }

    "the expected keys of a validation context include the deprecated single expected key" {
        val first = EphemeralKeyWithoutCert().publicKey
        val second = EphemeralKeyWithoutCert().publicKey

        CredentialValidationContext(expectedHolderKey = first, expectedHolderKeys = setOf(second))
            .allExpectedHolderKeys shouldBe setOf(first, second)
    }

    // The holder key of a VC-JWT is the did:key in `sub`; a JWK thumbprint is no key binding
    HolderKeyType.entries.asData(
        nameFn = { "a VC-JWT bound by the did:key of an expected key is stored, $it" }
    ) test { holderKeyType ->
        val issuance = issuance(holderKeyType)
        val holder = HolderAgent(
            holderKeyResolver = HolderKeyResolver.single(issuance.holderKey),
            credentialValidator = issuance.validator(),
        )

        val prepared = holder.prepareCredentialStorageBoundTo(
            input = issuance.vcJwtWithSubject(issuance.holderKey.publicKey.didEncoded).input(),
            scheme = scheme,
            policy = strictPolicy,
            expectedHolderKeys = setOf(issuance.holderKey.publicKey),
        ).getOrThrow()

        prepared.validation.report.decision shouldBe ACCEPTED
        prepared.holderKey shouldBe issuance.holderKey.publicKey
        holder.storeAccepted(prepared).getOrThrow().storedEntry.shouldNotBeNull()
        holder.getCredentials().shouldNotBeNull().shouldHaveSize(1)
    }

    HolderKeyType.entries.asData(
        nameFn = { "a VC-JWT whose sub is the JWK thumbprint of an expected key is rejected and not stored, $it" }
    ) test { holderKeyType ->
        val issuance = issuance(holderKeyType)
        val holder = HolderAgent(
            holderKeyResolver = HolderKeyResolver.single(issuance.holderKey),
            credentialValidator = issuance.validator(),
        )

        val prepared = holder.prepareCredentialStorageBoundTo(
            input = issuance.vcJwtWithSubject(issuance.holderKey.jsonWebKey.jwkThumbprint).input(),
            scheme = scheme,
            policy = strictPolicy,
            expectedHolderKeys = setOf(issuance.holderKey.publicKey),
        ).getOrThrow()

        prepared.validation.report.decision shouldBe REJECTED
        prepared.holderKey.shouldBeNull()
        holder.storeAccepted(prepared).getOrThrow().storedEntry.shouldBeNull()
        holder.getCredentials().shouldNotBeNull().shouldHaveSize(0)
    }
}

private suspend fun Issuance.vcJwtWithSubject(subject: String) = issuer.issueCredential(
    CredentialToBeIssued.VcJwt(
        subject = AtomicAttribute2023(
            subject,
            ConstantIndex.AtomicAttribute2023.CLAIM_GIVEN_NAME,
            "Susanne",
        ).toJsonElement(),
        expiration = Clock.System.now() + 1.days,
        scheme = scheme,
        subjectPublicKey = holderKey.publicKey,
        userInfo = OidcUserInfoExtended.fromOidcUserInfo(OidcUserInfo("subject")).getOrThrow(),
    )
).getOrThrow()

private fun resolverOf(vararg keys: KeyMaterial) = HolderKeyResolver { bound ->
    catching { keys.first { it.publicKey == bound } }
}
