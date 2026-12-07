package at.asitplus.wallet.lib.data.rfc.tokenStatusList.agents

import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.wallet.lib.cbor.CoseHeaderStatusList
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.RevocationList
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.RevocationList.Kind.STATUS_LIST
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.StatusListTokenPayload
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import kotlin.time.Instant

/**
 * The Issuer gives updated status information to the Status Issuer, who creates a Status List
 * Token. The Status Issuer provides the Status List Token to the Status Provider
 */
interface StatusIssuer {
    /**
     * @return a status list jwt.
     */
    suspend fun issueStatusListJwt(
        time: Instant? = null,
        kind: RevocationList.Kind = STATUS_LIST
    ): JwsCompact<JwsHeaderRfc7515, StatusListTokenPayload>

    /**
     * @return a status list jwt for the given [timePeriod].
     */
    suspend fun issueStatusListJwt(
        timePeriod: Int,
        kind: RevocationList.Kind = STATUS_LIST
    ): JwsCompact<JwsHeaderRfc7515, StatusListTokenPayload>

    /**
     * @return a status list cwt.
     */
    suspend fun issueStatusListCwt(
        time: Instant? = null,
        kind: RevocationList.Kind = STATUS_LIST
    ): CoseSign1<CoseHeaderStatusList, ByteArray>

    /**
     * @return a status list cwt for the given [timePeriod].
     */
    suspend fun issueStatusListCwt(
        timePeriod: Int,
        kind: RevocationList.Kind = STATUS_LIST
    ): CoseSign1<CoseHeaderStatusList, ByteArray>
}