package cash.p.zcash

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

private const val TONIC_DNS_FAILURE =
    "transport error: dns error: dns error: failed to lookup address information: Name or service not known"

class ZcashExceptionTest {

    @Test
    fun category_tlsOrHandshakeMessage_isTls() {
        assertCategory(FailureCategory.TLS, "TLS failure", "handshake failed", "tls handshake eof")
    }

    @Test
    fun category_timeoutMessage_isTimeout() {
        assertCategory(
            FailureCategory.TIMEOUT,
            "request timeout",
            "operation timed out",
            "deadline has elapsed",
            "connect timed out after 60 s",
        )
    }

    @Test
    fun category_connectivityMessage_isNetwork() {
        assertCategory(
            FailureCategory.NETWORK,
            "unexpected eof",
            "connection reset by peer",
            "network is unreachable",
            "socket closed",
            "dns error",
            "lookup failed",
            "could not resolve host",
            "transport error",
            "failed to connect",
            TONIC_DNS_FAILURE,
        )
    }

    @Test
    fun category_databaseMessage_isDatabase() {
        assertCategory(FailureCategory.DATABASE, "sqlite error code 5", "database is locked")
    }

    @Test
    fun category_databaseErrorWithSqliteTailMentioningTimeout_isDatabase() {
        assertCategory(
            FailureCategory.DATABASE,
            "error returned from database: (code: 14) unable to open database file " +
                "[sqlite: 14: os_unix.c:44000: (110) open(*.sqlite3) - Connection timed out]",
        )
    }

    @Test
    fun category_unrecognisedMessage_isOther() {
        assertCategory(FailureCategory.OTHER, "Invalid Key", "Sync ended at block 1 before target 2")
    }

    @Test
    fun stage_twoArgumentConstructor_isNull() {
        assertNull(ZcashException("failure", RuntimeException("cause")).stage)
    }

    @Test
    fun externalSigningRefusal_nativeRefusal_mapsEveryCode() {
        ExternalSigningRefusal.entries.forEach { refusal ->
            val message = "[external-signing:${refusal.code}] the signing device refuses"
            assertEquals(refusal, ZcashException(message).externalSigningRefusal, message)
        }
    }

    @Test
    fun externalSigningRefusal_wrappedNativeMessage_isStillFound() {
        val message = "prepare failed: [external-signing:shielded-recipients] the signing device " +
            "reviews at most 4 shielded recipients"

        val error = ZcashException(message)

        assertEquals(ExternalSigningRefusal.SHIELDED_RECIPIENTS, error.externalSigningRefusal)
        assertEquals(FailureCategory.OTHER, error.category)
    }

    @Test
    fun externalSigningRefusal_otherFailureOrUnknownCode_isNull() {
        assertNull(ZcashException("No feasible note selection found").externalSigningRefusal)
        assertNull(ZcashException("[external-signing:teleport] no").externalSigningRefusal)
    }

    @Test
    fun saplingPoolClosed_detectsMarkerAndIgnoresOtherErrors() {
        assertTrue(ZcashException("[sapling-closed] Sapling pool deposits are closed after NU8").saplingPoolClosed)
        assertFalse(ZcashException("No feasible note selection found").saplingPoolClosed)
    }

    @Test
    fun memoNotAllowed_detectsMarkerAndIgnoresOtherErrors() {
        val message = "[memo-not-allowed] A transparent or post-quantum output cannot carry a memo"
        assertTrue(ZcashException(message).memoNotAllowed)
        assertFalse(ZcashException("No feasible note selection found").memoNotAllowed)
    }

    @Test
    fun opReturnNotAllowed_detectsMarkerAndIgnoresOtherErrors() {
        val message = "[op-return-not-allowed] Only a payment to a P2PKH or TEX address can carry an OP_RETURN text"
        assertTrue(ZcashException(message).opReturnNotAllowed)
        assertFalse(ZcashException("[memo-not-allowed] no").opReturnNotAllowed)
    }

    @Test
    fun postQuantumAddress_detectsMarkerAndIgnoresOtherErrors() {
        val message = "[post-quantum-address] The signing device cannot pay a post-quantum address"
        val error = ZcashException(message)
        assertTrue(error.postQuantumAddress)
        assertFalse("zkool" in message.lowercase())
        assertFalse(ZcashException("No feasible note selection found").postQuantumAddress)
    }

    @Test
    fun seedMismatch_detectsMarkerAndIgnoresOtherErrors() {
        assertTrue(ZcashException("[seed-mismatch] The seed does not belong to this account").seedMismatch)
        assertFalse(ZcashException("[post-quantum-key-required] Post-quantum inputs need the seed").seedMismatch)
    }

    @Test
    fun postQuantumKeyRequired_detectsMarkerAndIgnoresOtherErrors() {
        assertTrue(
            ZcashException("[post-quantum-key-required] Post-quantum inputs need the seed").postQuantumKeyRequired
        )
        assertFalse(ZcashException("[seed-mismatch] The seed does not belong").postQuantumKeyRequired)
    }

    @Test
    fun transactionTooLarge_detectsMarkerAndIgnoresOtherErrors() {
        assertTrue(
            ZcashException("[tx-too-large] The transaction would exceed the relay size limit").transactionTooLarge
        )
        assertFalse(ZcashException("[dust-output] A post-quantum output is below").transactionTooLarge)
    }

    @Test
    fun dustOutput_detectsMarkerAndIgnoresOtherErrors() {
        assertTrue(ZcashException("[dust-output] A post-quantum output is below the dust threshold").dustOutput)
        assertFalse(ZcashException("[dust-change] Post-quantum change would be below").dustOutput)
    }

    @Test
    fun dustChange_detectsMarkerAndIgnoresOtherErrors() {
        assertTrue(ZcashException("[dust-change] Post-quantum change would be below the dust threshold").dustChange)
        assertFalse(ZcashException("[dust-output] A post-quantum output is below").dustChange)
    }

    @Test
    fun privateLookupFailure_everyNativeTag_isParsed() {
        val codes = listOf("unreachable", "busy", "behind", "update-needed", "unreadable", "wrong-chain")

        val failures = codes.map { ZcashException("[private-lookup:$it] detail").privateLookupFailure }

        assertEquals<List<PrivateLookupFailure?>>(PrivateLookupFailure.entries, failures)
    }

    @Test
    fun category_privateLookupFailureNamingATimeout_isOther() {
        listOf("unreachable", "added-later").forEach { code ->
            val failure = ZcashException("[private-lookup:$code] the request timed out")

            assertEquals(FailureCategory.OTHER, failure.category, code)
        }
    }

    @Test
    fun privateLookupFailure_tagInsideAServersOwnText_isNotBelieved() {
        val failure = ZcashException("status: Unknown, message: [private-lookup:busy] timed out")

        assertNull(failure.privateLookupFailure)
        assertEquals(FailureCategory.TIMEOUT, failure.category)
    }

    private fun assertCategory(expected: FailureCategory, vararg messages: String) {
        messages.forEach { message ->
            assertEquals(expected, ZcashException(message).category, message)
        }
    }
}
