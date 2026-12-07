package at.asitplus.wallet.lib.data

import at.asitplus.KmmResult
import at.asitplus.signum.indispensable.josef.typed
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.agent.EphemeralKeyWithSelfSignedCert
import at.asitplus.wallet.lib.agent.StatusListAgent
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.StatusListInfo
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.StatusListTokenPayload
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import at.asitplus.wallet.lib.jws.jwsCompactByHand
import at.asitplus.wallet.lib.jws.toJsonObject
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain

val StatusListTokenTypeValidationTest by matrixSuite {
    "jwt status list token type validation" - {
        "accepts typ=statuslist+jwt" {
            val issued = StatusListAgent(EphemeralKeyWithSelfSignedCert()).issueStatusListJwt()
            val statusListToken = StatusListJwt(issued, resolvedAt = null)

            statusListToken.validate(
                verifyJwsObject = { KmmResult.success(SignatureVerifier.Success) },
                revocationListInfo = StatusListInfo(index = 0u, uri = issued.payload.subject),
                isInstantInThePast = { false },
            ).isSuccess shouldBe true
        }

        "rejects typ=application/statuslist+jwt" {
            val issued = StatusListAgent(EphemeralKeyWithSelfSignedCert()).issueStatusListJwt()
            // Assembled by hand, as the signature is copied over from the issued token
            val statusListToken = StatusListJwt(
                value = jwsCompactByHand(
                    header = issued.header.copy(type = MediaTypes.Application.STATUSLIST_JWT).toJsonObject(),
                    payload = issued.raw.plainPayload,
                    signature = issued.raw.plainSignature,
                ).typed<JwsHeaderRfc7515, StatusListTokenPayload>(),
                resolvedAt = null,
            )

            statusListToken.validate(
                verifyJwsObject = { KmmResult.success(SignatureVerifier.Success) },
                revocationListInfo = StatusListInfo(index = 0u, uri = issued.payload.subject),
                isInstantInThePast = { false },
            ).exceptionOrNull().toString().shouldContain("Invalid type header")
        }
    }
}
