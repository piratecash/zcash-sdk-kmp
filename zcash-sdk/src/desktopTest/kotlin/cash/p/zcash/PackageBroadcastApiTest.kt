package cash.p.zcash

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PackageBroadcastApiTest {

    @Test
    fun parseBroadcastResult_queuedStatus_isAcceptedWithTheTxid() {
        val result = parseBroadcastResult(
            """{"errorCode":0,"message":"a1b2","inputsReleased":false,"status":"queued"}""",
        )

        assertEquals(BroadcastStatus.QUEUED, result.status)
        assertTrue(result.accepted)
        assertEquals("a1b2", result.message)
    }

    @Test
    fun parseBroadcastResult_acceptedAndRejectedStatus_decideAccepted() {
        val accepted = parseBroadcastResult("""{"errorCode":0,"message":"a1b2","status":"accepted"}""")
        val rejected = parseBroadcastResult("""{"errorCode":-26,"message":"mempool full","status":"rejected"}""")

        assertEquals(BroadcastStatus.ACCEPTED, accepted.status)
        assertTrue(accepted.accepted)
        assertEquals(BroadcastStatus.REJECTED, rejected.status)
        assertFalse(rejected.accepted)
    }

    @Test
    fun parseBroadcastResult_unknownStatus_failsWithAZcashException() {
        assertFailsWith<ZcashException> {
            parseBroadcastResult("""{"errorCode":0,"message":"a1b2","status":"lost"}""")
        }
    }

    @Test
    fun parseTransactions_failedFlag_reachesTheTransaction() {
        val transactions = parseTransactions(
            """[{"id":0,"txid":"ab","height":10,"time":1,"value":-40000,"failed":true},""" +
                """{"id":7,"txid":"cd","height":9,"time":1,"value":5000}]""",
        )

        assertEquals(listOf(true, false), transactions.map(Transaction::failed))
    }

    @Test
    fun parseTransactionPlan_steps_reachThePlanAndDefaultToOne() {
        val plan = """{"height":10,"inputs":[],"outputs":[],"fee":20000,"canSign":true,"canBroadcast":true"""

        assertEquals(2, parseTransactionPlan("$plan,\"steps\":2}").steps)
        assertEquals(1, parseTransactionPlan("$plan}").steps)
    }

    @Test
    fun encodeSendSummary_summary_isTheJsonTheNativeSideParses() {
        val json = encodeSendSummary(SendSummary(listOf("t1recipient"), 40_000))

        assertEquals("""{"recipients":["t1recipient"],"amount":40000}""", json)
        assertNull(encodeSendSummary(null))
    }

    @Test
    fun sendSummary_noRecipientBlankRecipientOrNegativeAmount_isRejected() {
        assertFailsWith<IllegalArgumentException> { SendSummary(emptyList(), 1) }
        assertFailsWith<IllegalArgumentException> { SendSummary(listOf(" "), 1) }
        assertFailsWith<IllegalArgumentException> { SendSummary(listOf("t1recipient"), -1) }
    }

    @Test
    fun texRefusal_nativeRefusal_mapsEveryCode() {
        TexRefusal.entries.forEach { refusal ->
            val message = "prepare failed: [tex:${refusal.code}] the payment cannot be made"
            assertEquals(refusal, ZcashException(message).texRefusal, message)
        }
    }

    @Test
    fun texRefusal_otherFailureOrUnknownCode_isNull() {
        assertNull(ZcashException("No feasible note selection found").texRefusal)
        assertNull(ZcashException("[tex:teleport] no").texRefusal)
        assertNull(ZcashException("[external-signing:sapling] no").texRefusal)
    }

    @Test
    fun signedSummary_smartTransparent_paysTheFirstRecipientWhatItsInputsLeaveAfterTheFee() {
        val plan = TransactionPlan(
            height = 1,
            inputs = listOf(PlanInput(Pool.TRANSPARENT, 70_000L, "ZEC"), PlanInput(Pool.TRANSPARENT, 30_000L, "ZEC")),
            outputs = emptyList(),
            fee = 15_000L,
            canSign = true,
            canBroadcast = true,
        )

        val summary = signedSummary(listOf(Recipient("u1shield", 1L)), plan, PaymentOptions(smartTransparent = true))

        assertEquals(SendSummary(listOf("u1shield"), 85_000L), summary)
    }

    @Test
    fun requestedOpReturn_onePositiveSoftwarePayment_isItsText() {
        val recipient = Recipient("t1vault", 1L, opReturn = "=:r:t1refund")

        assertEquals("=:r:t1refund", requestedOpReturn(listOf(recipient), PaymentOptions()))
    }

    @Test
    fun requestedOpReturn_severalRecipientsNoAmountOrADeviceSigner_isRejected() {
        val recipient = Recipient("t1vault", 1L, opReturn = "=:r:t1refund")
        val software = PaymentOptions()
        for ((recipients, options) in listOf(
            listOf(recipient, Recipient("t1other", 1L)) to software,
            listOf(Recipient("t1other", 1L), recipient) to software,
            listOf(recipient.copy(amount = 0L)) to software,
            listOf(recipient) to PaymentOptions(hardwareSigning = true),
            listOf(recipient) to PaymentOptions(externalPcztSigning = true),
        )) {
            assertFailsWith<IllegalArgumentException> { requestedOpReturn(recipients, options) }
        }
    }

    @Test
    fun requestedOpReturn_withoutAText_isNullWhateverElseIsAsked() {
        val recipients = listOf(Recipient("t1first", 0L), Recipient("t1second", 1L))

        assertNull(requestedOpReturn(recipients, PaymentOptions(hardwareSigning = true)))
        assertNull(requestedOpReturn(emptyList(), PaymentOptions(externalPcztSigning = true)))
    }

    @Test
    fun requireOpReturn_planWithoutTheTextOrWithAnotherOne_isRefused() {
        val plan = TransactionPlan(
            height = 1,
            inputs = emptyList(),
            outputs = emptyList(),
            fee = 4_000L,
            canSign = true,
            canBroadcast = true,
            opReturn = "=:r:t1refund",
        )

        requireOpReturn("=:r:t1refund", plan)
        for (other in listOf(null, "=:r:t1other", "=:r:t1refund ")) {
            assertFailsWith<ZcashException> { requireOpReturn("=:r:t1refund", plan.copy(opReturn = other)) }
        }
    }

    @Test
    fun toPoolBalance_trailingGroupCount_isSetOnTheTransparentPoolOnly() {
        val balance = (LongArray(20) + 2L).toPoolBalance()

        assertEquals(2, balance[Pool.TRANSPARENT].transparentGroups)
        assertEquals(0, balance[Pool.SAPLING].transparentGroups)
        assertEquals(Balance(), balance[Pool.POST_QUANTUM])
    }
}
