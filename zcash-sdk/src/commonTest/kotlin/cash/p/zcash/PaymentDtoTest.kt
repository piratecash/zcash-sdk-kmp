package cash.p.zcash

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PaymentDtoTest {

    @Test
    fun encodeRecipients_poolsNullAndMemoPresent_omitsPoolsButKeepsMemo() {
        val json = encodeRecipients(
            listOf(Recipient(address = "u1testaddress", amount = 100_000, pools = null, memo = "thanks")),
        )

        assertTrue(json.contains("\"address\":\"u1testaddress\""))
        assertTrue(json.contains("\"amount\":100000"))
        assertTrue(json.contains("\"memo\":\"thanks\""))
        assertFalse(json.contains("\"pools\""))
    }

    @Test
    fun encodeRecipients_poolsSet_encodesPoolSetMaskNotOrdinal() {
        val json = encodeRecipients(
            listOf(Recipient(address = "u1x", amount = 1, pools = PoolSet.of(Pool.SAPLING, Pool.ORCHARD))),
        )

        assertTrue(json.contains("\"pools\":6"))
    }

    @Test
    fun encodeRecipients_opReturn_isItsOwnFieldAndOmittedWhenNull() {
        val withText = encodeRecipients(listOf(Recipient("t1vault", 1, opReturn = "=:r:t1refund")))
        val withMemo = encodeRecipients(listOf(Recipient("t1vault", 1, memo = "thanks")))

        assertEquals("""[{"address":"t1vault","amount":1,"opReturn":"=:r:t1refund"}]""", withText)
        assertEquals("""[{"address":"t1vault","amount":1,"memo":"thanks"}]""", withMemo)
    }

    @Test
    fun recipient_opReturnEmptyOrOver80Utf8Bytes_isRejected() {
        for (text in listOf("", "x".repeat(81), "я".repeat(41))) {
            assertFailsWith<IllegalArgumentException>(text) { Recipient("t1vault", 1, opReturn = text) }
        }
        for (text in listOf("x", "x".repeat(80), "я".repeat(40))) {
            assertEquals(text, Recipient("t1vault", 1, opReturn = text).opReturn)
        }
    }

    @Test
    fun parseTransactionPlan_opReturn_reachesThePlanAndDefaultsToNull() {
        val plan = """{"height":10,"inputs":[],"outputs":[],"fee":4000,"canSign":true,"canBroadcast":true"""

        assertEquals("=:r:t1refund", parseTransactionPlan("$plan,\"opReturn\":\"=:r:t1refund\"}").opReturn)
        assertNull(parseTransactionPlan("$plan,\"opReturn\":null}").opReturn)
        assertNull(parseTransactionPlan("$plan}").opReturn)
    }

    @Test
    fun parseTransactionPlan_inputWithNullAmount_parsesAsNull() {
        val json = """
            {"height":2500000,
             "inputs":[{"pool":2,"amount":null,"assetName":"ZEC"}],
             "outputs":[{"pool":1,"amount":40000,"address":"u1out","assetName":"ZEC"}],
             "fee":10000,"canSign":true,"canBroadcast":false}
        """

        val plan = parseTransactionPlan(json)

        assertEquals(
            TransactionPlan(
                height = 2_500_000,
                inputs = listOf(PlanInput(Pool.ORCHARD, amount = null, assetName = "ZEC")),
                outputs = listOf(PlanOutput(Pool.SAPLING, amount = 40_000, address = "u1out", assetName = "ZEC")),
                fee = 10_000,
                canSign = true,
                canBroadcast = false,
            ),
            plan,
        )
    }

    @Test
    fun parseBroadcastResult_zeroErrorCode_isAcceptedAndCarriesTheTxid() {
        val result = parseBroadcastResult("""{"errorCode":0,"message":"a1b2c3"}""")

        assertTrue(result.accepted)
        assertEquals("a1b2c3", result.message)
    }

    @Test
    fun parseBroadcastResult_nonZeroErrorCode_keepsCodeAndReason() {
        val result = parseBroadcastResult(
            """{"errorCode":-25,"message":"tx already committed to best chain"}"""
        )

        assertFalse(result.accepted)
        assertEquals(-25, result.errorCode)
        assertEquals("tx already committed to best chain", result.message)
    }

    @Test
    fun parseBroadcastResult_inputsReleased_reachesTheCaller() {
        val result = parseBroadcastResult(
            """{"errorCode":-26,"message":"bad-txns","inputsReleased":true}"""
        )

        assertTrue(result.inputsReleased)
    }

    @Test
    fun parseBroadcastResult_saplingFrozen_reachesTheCaller() {
        val result = parseBroadcastResult(
            """{"errorCode":0,"message":"a1b2","status":"queued","saplingFrozen":true}"""
        )

        assertTrue(result.saplingFrozen)
        assertTrue(result.accepted)
    }

    @Test
    fun parseBroadcastResult_withoutSaplingFrozen_isNotFrozen() {
        val result = parseBroadcastResult("""{"errorCode":-25,"message":"busy","status":"rejected"}""")

        assertFalse(result.saplingFrozen)
    }

    @Test
    fun parseMaxSendable_readsAmountAndFee() {
        assertEquals(
            MaxSendable(amount = 85_000, fee = 20_000, limitedBySize = false),
            parseMaxSendable("""{"amount":85000,"fee":20000,"limitedBySize":false}"""),
        )
    }

    @Test
    fun parseMaxSendable_limitedBySize_reachesTheCaller() {
        val max = parseMaxSendable("""{"amount":85000,"fee":20000,"limitedBySize":true}""")

        assertTrue(max.limitedBySize)
    }

    @Test
    fun parseMaxSendable_sourcePools_reachTheCallerWithEveryBit() {
        val max = parseMaxSendable("""{"amount":97000,"fee":3000,"limitedBySize":false,"sourcePools":29}""")

        assertEquals(
            PoolSet.of(Pool.TRANSPARENT, Pool.ORCHARD, Pool.IRONWOOD, Pool.POST_QUANTUM),
            max.sourcePools,
        )
    }

    @Test
    fun parseMaxSendable_sourcePoolsNullOrFromAnOlderNative_isNull() {
        val absent = parseMaxSendable("""{"amount":97000,"fee":3000,"limitedBySize":false}""")
        val explicit = parseMaxSendable("""{"amount":97000,"fee":3000,"limitedBySize":false,"sourcePools":null}""")

        assertEquals(listOf(null, null), listOf(absent.sourcePools, explicit.sourcePools))
    }
}
