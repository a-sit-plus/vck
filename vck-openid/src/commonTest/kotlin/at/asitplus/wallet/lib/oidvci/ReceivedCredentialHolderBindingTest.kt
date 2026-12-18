package at.asitplus.wallet.lib.oidvci

import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.HolderKeyResolver
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023
import at.asitplus.wallet.lib.jws.JwsContentTypeConstants
import at.asitplus.wallet.lib.jws.JwsHeaderCertOrJwk
import at.asitplus.wallet.lib.jws.SignJwt
import at.asitplus.wallet.lib.openid.HolderKeyType
import at.asitplus.wallet.lib.openid.withHolderKeyTypes
import at.asitplus.wallet.lib.validation.CheckOutcome
import at.asitplus.wallet.lib.validation.CredentialChecks
import at.asitplus.wallet.lib.validation.CredentialValidationInput
import at.asitplus.wallet.lib.validation.HolderBindingPolicy
import at.asitplus.wallet.lib.validation.StatusPolicy
import at.asitplus.wallet.lib.validation.TrustPolicy
import at.asitplus.wallet.lib.validation.ValidationDecision
import at.asitplus.wallet.lib.validation.ValidationPolicy
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.time.Duration

val ReceivedCredentialHolderBindingTest by matrixSuite {
    // a foreign key is another key of the same type as the proof key
    val responses = listOf("unbound", "proof key", "foreign key").withHolderKeyTypes()

    listOf(true, false).asData(nameFn = { "holder binding required: $it" }) - { bindingRequired ->
        listOf(HolderBindingPolicy.None, HolderBindingPolicy.RequireExpectedKey, HolderBindingPolicy.RequireNoKey)
            .asData(nameFn = { "caller policy: $it" }) - { callerBinding ->
                responses.asData(nameFn = { "response: ${it.first}, ${it.second}" }) test { (binding, holderKeyType) ->
                    val proofKey = holderKeyType.create()
                    val responseKey = when (binding) {
                        "proof key" -> proofKey
                        "foreign key" -> holderKeyType.create()
                        else -> null
                    }
                    val signed = SignJwt<JsonObject>(EphemeralKeyWithoutCert(), JwsHeaderCertOrJwk())(
                        type = JwsContentTypeConstants.SD_JWT,
                        payload = buildJsonObject {
                            put("iss", "https://issuer.example.com")
                            put("vct", AtomicAttribute2023.sdJwtType)
                            responseKey?.let { key ->
                                put("cnf", buildJsonObject {
                                    put("jwk", joseCompliantSerializer.encodeToJsonElement(
                                        JsonWebKey.serializer(), key.jsonWebKey
                                    ))
                                })
                            }
                        },
                        serializer = JsonObject.serializer(),
                    ).getOrThrow()
                    val holder = HolderAgent(holderKeyResolver = HolderKeyResolver.single(proofKey))
                    val received = ReceivedCredential.Decoded(
                        input = CredentialValidationInput.SdJwtVc("${signed}~"),
                        proofKeys = if (bindingRequired) setOf(proofKey.publicKey) else emptySet(),
                        holderBindingRequired = bindingRequired,
                    )

                    val prepared = received.prepareCredentialStorage(
                        holder = holder,
                        scheme = AtomicAttribute2023,
                        policy = ValidationPolicy(
                            trust = TrustPolicy.IntegrityOnly,
                            status = StatusPolicy.Skip,
                            timeLeeway = Duration.ZERO,
                            requireTimeliness = false,
                            holderBinding = callerBinding,
                        ),
                    ).getOrThrow()

                    val accepted = if (bindingRequired) binding == "proof key" else binding == "unbound"
                    val outcome = prepared.validation.report.checks.shouldBeInstanceOf<CredentialChecks>().holderBinding
                    if (accepted) {
                        outcome shouldBe CheckOutcome.Passed
                        prepared.validation.report.decision shouldBe ValidationDecision.ACCEPTED
                        holder.storeAccepted(prepared).getOrThrow().storedEntry.shouldNotBeNull()
                    } else {
                        outcome.shouldBeInstanceOf<CheckOutcome.Failed>()
                        holder.storeAccepted(prepared).getOrThrow().storedEntry.shouldBeNull()
                        holder.storeAfterUserConsent(prepared).isFailure shouldBe true
                    }
                }
            }
    }

    HolderKeyType.entries.asData(
        nameFn = {
            "a credential of a proof with an unknown key is expected to be bound to the key of a holder " +
                "with one key, $it"
        }
    ) test { holderKeyType ->
        val holderKey = holderKeyType.create()
        val received = ReceivedCredential.Decoded(
            input = boundSdJwtVc(holderKey),
            proofKeys = emptySet(),
        )

        @Suppress("DEPRECATION") // tests the fallback of the deprecated constructor for an unknown proof key
        val single = HolderAgent(holderKey)
        val resolving = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKey))

        received.prepareCredentialStorage(single, AtomicAttribute2023, lenientPolicy).getOrThrow()
            .validation.report.decision shouldBe ValidationDecision.ACCEPTED
        // A holder with a resolver can not know which key to expect: the caller has to say, so it fails
        received.prepareCredentialStorage(resolving, AtomicAttribute2023, lenientPolicy)
            .exceptionOrNull().shouldBeInstanceOf<IllegalStateException>()
    }
}

private val lenientPolicy = ValidationPolicy(
    trust = TrustPolicy.IntegrityOnly,
    status = StatusPolicy.Skip,
    timeLeeway = Duration.ZERO,
    requireTimeliness = false,
)

private suspend fun boundSdJwtVc(key: EphemeralKeyWithoutCert): CredentialValidationInput.SdJwtVc {
    val signed = SignJwt<JsonObject>(EphemeralKeyWithoutCert(), JwsHeaderCertOrJwk())(
        type = JwsContentTypeConstants.SD_JWT,
        payload = buildJsonObject {
            put("iss", "https://issuer.example.com")
            put("vct", AtomicAttribute2023.sdJwtType)
            put("cnf", buildJsonObject {
                put("jwk", joseCompliantSerializer.encodeToJsonElement(JsonWebKey.serializer(), key.jsonWebKey))
            })
        },
        serializer = JsonObject.serializer(),
    ).getOrThrow()
    return CredentialValidationInput.SdJwtVc("${signed}~")
}
