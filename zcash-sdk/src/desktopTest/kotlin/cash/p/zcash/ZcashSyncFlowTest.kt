package cash.p.zcash

import co.touchlab.kermit.LogWriter
import co.touchlab.kermit.Logger
import co.touchlab.kermit.Severity
import kotlin.test.Test
import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.test.runTest

private const val ACCOUNT_ID = 7
private const val LOCAL_HEIGHT = 2_500_000
private const val TARGET_HEIGHT = 2_500_100

class ZcashSyncFlowTest {

    @Test
    fun syncFlow_nativeFails_emitsFailedWithoutSynced() = runTest {
        val failure = ZcashException("compact block stream failed")
        val states = syncFlow(
            accountIds = listOf(ACCOUNT_ID),
            actionsPerSync = 1,
            transparentLimit = 1,
            checkpointAge = 1,
            blockDownload = BlockDownload(),
            mutex = Mutex(),
            backend = FakeSyncBackend(syncFailure = failure),
        ).toList()

        assertEquals(SyncState.Connecting, states.first())
        val failed = assertIs<SyncState.Failed>(states.last())
        assertEquals(failure.message, failed.error.message)
        assertTrue(SyncState.Synced !in states)
    }

    @Test
    fun syncFlow_nativeReturnsBeforeTarget_reportsFailureInsteadOfSynced() = runTest {
        val states = syncFlow(
            accountIds = listOf(ACCOUNT_ID),
            actionsPerSync = 1,
            transparentLimit = 1,
            checkpointAge = 1,
            blockDownload = BlockDownload(),
            mutex = Mutex(),
            backend = FakeSyncBackend(localHeight = LOCAL_HEIGHT),
        ).toList()

        assertEquals(SyncState.Syncing(LOCAL_HEIGHT, TARGET_HEIGHT), states[1])
        val failure = assertIs<SyncState.Failed>(states.last())
        assertTrue(failure.error.message.orEmpty().contains("before target"))
        assertTrue(SyncState.Synced !in states)
    }

    @Test
    fun syncFlow_nativeWentToALowerHeight_isSyncedOnceTheWalletIsThere() = runTest {
        listOf(LOCAL_HEIGHT to true, LOCAL_HEIGHT - 1 to false).forEach { (localHeight, synced) ->
            val backend = FakeSyncBackend(localHeight = localHeight, reached = LOCAL_HEIGHT)

            val states = syncFlowOf(backend).toList()

            assertEquals(synced, states.last() == SyncState.Synced, "localHeight=$localHeight")
        }
    }

    @Test
    fun syncFlow_nativeWentToALowerHeight_endsItsProgressThere() = runTest {
        val backend = FakeSyncBackend(localHeight = LOCAL_HEIGHT, reached = LOCAL_HEIGHT)

        val states = syncFlowOf(backend).toList()

        assertEquals(
            listOf(SyncState.Syncing(LOCAL_HEIGHT, LOCAL_HEIGHT), SyncState.Synced),
            states.takeLast(2),
        )
    }

    @Test
    fun syncFlow_requestedAccountIsMissing_reportsFailureInsteadOfSynced() = runTest {
        val states = syncFlow(
            accountIds = listOf(ACCOUNT_ID),
            actionsPerSync = 1,
            transparentLimit = 1,
            checkpointAge = 1,
            blockDownload = BlockDownload(),
            mutex = Mutex(),
            backend = FakeSyncBackend(localHeight = null),
        ).toList()

        val failure = assertIs<SyncState.Failed>(states.last())
        assertTrue(failure.error.message.orEmpty().contains("requested accounts"))
        assertTrue(SyncState.Synced !in states)
    }

    @Test
    fun syncFlow_finalHeightReadFails_reportsTheReadFailureInsteadOfSynced() = runTest {
        val readFailure = ZcashException("account height read failed")
        val states = syncFlow(
            accountIds = listOf(ACCOUNT_ID),
            actionsPerSync = 1,
            transparentLimit = 1,
            checkpointAge = 1,
            blockDownload = BlockDownload(),
            mutex = Mutex(),
            backend = FakeSyncBackend(heightFailure = readFailure),
        ).toList()

        val failure = assertIs<SyncState.Failed>(states.last())
        assertEquals(readFailure.message, failure.error.message)
        assertTrue(SyncState.Synced !in states)
    }

    @Test
    fun syncFlow_targetFails_rethrowsWithTargetStage() = runTest {
        val failure = ZcashException("transport error: dns error")

        val thrown = assertFailsWith<ZcashException> {
            syncFlowOf(FakeSyncBackend(targetFailure = failure)).toList()
        }

        assertEquals(SyncStage.TARGET, thrown.stage)
        assertEquals(failure.message, thrown.message)
        assertSame(failure, thrown.cause)
    }

    @Test
    fun syncFlow_serverTipFarBelowSyncedHeight_failsAtTargetStage() = runTest {
        val backend = FakeSyncBackend(target = LOCAL_HEIGHT - 1_000, heightBeforeSync = LOCAL_HEIGHT)

        val thrown = assertFailsWith<ZcashException> { syncFlowOf(backend).toList() }

        assertEquals(SyncStage.TARGET, thrown.stage)
        assertEquals(FailureCategory.NETWORK, thrown.category)
        assertFalse(backend.synchronizeCalled)
    }

    @Test
    fun syncFlow_serverTipSlightlyBelowSyncedHeight_syncs() = runTest {
        val backend = FakeSyncBackend(
            localHeight = LOCAL_HEIGHT,
            target = LOCAL_HEIGHT - 5,
            heightBeforeSync = LOCAL_HEIGHT,
        )

        val states = syncFlowOf(backend).toList()

        assertTrue(backend.synchronizeCalled)
        assertEquals(SyncState.Synced, states.last())
    }

    @Test
    fun syncFlow_targetFailsWithForeignThrowable_wrapsItWithTargetStage() = runTest {
        val failure = IllegalStateException("socket closed")

        val thrown = assertFailsWith<ZcashException> {
            syncFlowOf(FakeSyncBackend(targetFailure = failure)).toList()
        }

        assertEquals(SyncStage.TARGET, thrown.stage)
        assertEquals(failure.message, thrown.message)
        assertSame(failure, thrown.cause)
    }

    @Test
    fun syncFlow_targetCancelled_rethrowsCancellationUnwrapped() = runTest {
        val cancellation = CancellationException("collector cancelled")

        val thrown = assertFailsWith<CancellationException> {
            syncFlowOf(FakeSyncBackend(targetFailure = cancellation)).toList()
        }

        assertSame(cancellation, thrown)
    }

    @Test
    fun syncFlow_nativeFails_emitsFailedWithScanStage() = runTest {
        val failure = ZcashException("compact block stream failed")

        val states = syncFlowOf(FakeSyncBackend(syncFailure = failure)).toList()

        val error = assertIs<ZcashException>(assertIs<SyncState.Failed>(states.last()).error)
        assertEquals(SyncStage.SCAN, error.stage)
        assertEquals(failure.message, error.message)
    }

    @Test
    fun syncFlow_accountHeightFails_emitsFailedWithAccountHeightStage() = runTest {
        val failure = ZcashException("account height read failed")

        val states = syncFlowOf(FakeSyncBackend(heightFailure = failure)).toList()

        val error = assertIs<ZcashException>(assertIs<SyncState.Failed>(states.last()).error)
        assertEquals(SyncStage.ACCOUNT_HEIGHT, error.stage)
        assertEquals(failure.message, error.message)
    }

    @Test
    fun syncFlow_completesShortOfTarget_emitsFailedWithScanStage() = runTest {
        listOf(LOCAL_HEIGHT, null).forEach { localHeight ->
            val states = syncFlowOf(FakeSyncBackend(localHeight = localHeight)).toList()

            val error = assertIs<ZcashException>(assertIs<SyncState.Failed>(states.last()).error)
            assertEquals(SyncStage.SCAN, error.stage, "localHeight=$localHeight")
        }
    }

    @Test
    fun syncFlow_nativeReachesTarget_emitsSyncedAfterTheFinalHeight() = runTest {
        val states = syncFlow(
            accountIds = listOf(ACCOUNT_ID),
            actionsPerSync = 1,
            transparentLimit = 1,
            checkpointAge = 1,
            blockDownload = BlockDownload(),
            mutex = Mutex(),
            backend = FakeSyncBackend(localHeight = TARGET_HEIGHT),
        ).toList()

        assertEquals(
            listOf(
                SyncState.Connecting,
                SyncState.Syncing(TARGET_HEIGHT, TARGET_HEIGHT),
                SyncState.Synced,
            ),
            states,
        )
    }

    @Test
    fun syncFlow_cancelledNativeRun_emitsStopped() = runTest {
        val states = syncFlow(
            accountIds = listOf(ACCOUNT_ID),
            actionsPerSync = 1,
            transparentLimit = 1,
            checkpointAge = 1,
            blockDownload = BlockDownload(),
            mutex = Mutex(),
            backend = FakeSyncBackend(
                syncFailure = ZcashException("Sync canceled"),
                cancelRequested = true,
            ),
        ).toList()

        assertEquals(SyncState.Stopped, states.last())
        assertTrue(SyncState.Synced !in states)
    }

    @Test
    fun syncFlow_repeatedProgressAndFinalHeight_emitsEachStateOnce() = runTest {
        val states = syncFlow(
            accountIds = listOf(ACCOUNT_ID),
            actionsPerSync = 1,
            transparentLimit = 1,
            checkpointAge = 1,
            blockDownload = BlockDownload(),
            mutex = Mutex(),
            backend = FakeSyncBackend(
                localHeight = TARGET_HEIGHT,
                progress = SyncProgress(TARGET_HEIGHT, 0),
                syncDelayMs = 1_000,
            ),
        ).toList()

        assertEquals(
            listOf(
                SyncState.Connecting,
                SyncState.Syncing(TARGET_HEIGHT, TARGET_HEIGHT),
                SyncState.Synced,
            ),
            states,
        )
    }

    @Test
    fun syncFlow_progressAndFinalHeightExceedTarget_clampsAndDeduplicatesStates() = runTest {
        val states = syncFlow(
            accountIds = listOf(ACCOUNT_ID),
            actionsPerSync = 1,
            transparentLimit = 1,
            checkpointAge = 1,
            blockDownload = BlockDownload(),
            mutex = Mutex(),
            backend = FakeSyncBackend(
                localHeight = TARGET_HEIGHT + 100,
                progress = SyncProgress(TARGET_HEIGHT + 200, 0),
                syncDelayMs = 1_000,
            ),
        ).toList()

        assertEquals(
            listOf(
                SyncState.Connecting,
                SyncState.Syncing(TARGET_HEIGHT, TARGET_HEIGHT),
                SyncState.Synced,
            ),
            states,
        )
    }

    @Test
    fun sync_actionsPerSyncOmitted_passesPublicDefaultToBackend() = runTest {
        val backend = FakeSyncBackend()

        ZcashWallet.forSyncTest(backend).sync(accountIds = listOf(ACCOUNT_ID)).toList()

        assertEquals(10_000, backend.receivedActionsPerSync)
    }

    @Test
    fun sync_blockDownloadGiven_reachesTheBackend() = runTest {
        val backend = FakeSyncBackend()

        ZcashWallet.forSyncTest(backend)
            .sync(accountIds = listOf(ACCOUNT_ID), blockDownload = BlockDownload(2, 8))
            .toList()

        assertEquals(BlockDownload(2, 8), backend.receivedBlockDownload)
    }

    @Test
    fun sync_blockDownloadOmitted_passesThePublicDefaultToBackend() = runTest {
        val backend = FakeSyncBackend()

        ZcashWallet.forSyncTest(backend).sync(accountIds = listOf(ACCOUNT_ID)).toList()

        assertEquals(BlockDownload(16, 128), backend.receivedBlockDownload)
    }

    @Test
    fun sync_publicLookupConsent_reachesTheBackendOnlyWhenGiven() = runTest {
        listOf(PublicLookupConsent(7), null).forEach { consent ->
            val backend = FakeSyncBackend()

            ZcashWallet.forSyncTest(backend).sync(listOf(ACCOUNT_ID), publicLookup = consent).toList()

            assertEquals(consent, backend.receivedPublicLookup)
        }
    }

    @Test
    fun sync_flowCollectedAgain_doesNotReuseTheConsent() = runTest {
        val backend = FakeSyncBackend()
        val sync = ZcashWallet.forSyncTest(backend).sync(listOf(ACCOUNT_ID), publicLookup = PublicLookupConsent(7))
        sync.toList()

        sync.toList()

        assertNull(backend.receivedPublicLookup)
    }

    @Test
    fun sync_collectionStoppedBeforeTheSync_spendsTheConsent() = runTest {
        val backend = FakeSyncBackend()
        val sync = ZcashWallet.forSyncTest(backend).sync(listOf(ACCOUNT_ID), publicLookup = PublicLookupConsent(7))
        sync.first()
        assertFalse(backend.synchronizeCalled)

        sync.toList()

        assertNull(backend.receivedPublicLookup)
    }

    @Test
    fun sync_successfulNoOp_writesNoLogs() = runTest {
        val records = captureLogs {
            ZcashWallet.forSyncTest(FakeSyncBackend()).sync(listOf(ACCOUNT_ID)).toList()
        }

        assertTrue(records.isEmpty())
    }

    @Test
    fun sync_progressingPass_writesOnlyFirstProgressAndTerminalLogs() = runTest {
        val records = captureLogs {
            ZcashWallet.forSyncTest(
                FakeSyncBackend(
                    progress = SyncProgress(LOCAL_HEIGHT, 0),
                    syncDelayMs = 1_000,
                )
            ).sync(listOf(ACCOUNT_ID)).toList()
        }

        assertEquals(2, records.size)
    }

    @Test
    fun sync_failure_writesOneSanitizedTerminalLog() = runTest {
        val secret = "seed abandon abandon private-key"
        val records = captureLogs {
            ZcashWallet.forSyncTest(
                FakeSyncBackend(syncFailure = ZcashException("TLS failure $secret"))
            ).sync(listOf(ACCOUNT_ID)).toList()
        }

        assertEquals(1, records.size)
        assertTrue(records.none { it.message.contains(secret) || it.throwable?.message.orEmpty().contains(secret) })
    }

    @Test
    fun sync_cancelled_writesOneSanitizedTerminalLog() = runTest {
        val secret = "viewing-key-secret"
        val records = captureLogs {
            ZcashWallet.forSyncTest(
                FakeSyncBackend(
                    syncFailure = ZcashException("Sync canceled $secret"),
                    cancelRequested = true,
                )
            ).sync(listOf(ACCOUNT_ID)).toList()
        }

        assertEquals(1, records.size)
        assertTrue(records.none { it.message.contains(secret) || it.throwable?.message.orEmpty().contains(secret) })
    }

    private fun syncFlowOf(backend: FakeSyncBackend) = syncFlow(
        accountIds = listOf(ACCOUNT_ID),
        actionsPerSync = 1,
        transparentLimit = 1,
        checkpointAge = 1,
        blockDownload = BlockDownload(),
        mutex = Mutex(),
        backend = backend,
    )

    private suspend fun captureLogs(block: suspend () -> Unit): List<LogRecord> {
        val previousWriters = Logger.config.logWriterList
        val previousSeverity = Logger.config.minSeverity
        val writer = CapturingLogWriter()
        Logger.setLogWriters(writer)
        Logger.setMinSeverity(Severity.Debug)
        return try {
            block()
            writer.records
        } finally {
            Logger.setLogWriters(previousWriters)
            Logger.setMinSeverity(previousSeverity)
        }
    }
}

private class FakeSyncBackend(
    private val localHeight: Int? = TARGET_HEIGHT,
    private val target: Int = TARGET_HEIGHT,
    private val reached: Int = target,
    private val heightBeforeSync: Int? = null,
    private val targetFailure: Throwable? = null,
    private val syncFailure: ZcashException? = null,
    private val heightFailure: ZcashException? = null,
    private val progress: SyncProgress? = null,
    private val syncDelayMs: Long = 0,
    override val cancelRequested: Boolean = false,
) : SyncBackend {

    var receivedActionsPerSync: Int? = null
        private set

    var receivedBlockDownload: BlockDownload? = null
        private set

    var receivedPublicLookup: PublicLookupConsent? = null
        private set

    var synchronizeCalled = false
        private set

    override suspend fun latestHeight(): Int {
        targetFailure?.let { throw it }
        return target
    }

    override suspend fun synchronize(
        accountIds: List<Int>,
        target: Int,
        actionsPerSync: Int,
        transparentLimit: Int,
        checkpointAge: Int,
        blockDownload: BlockDownload,
        publicLookup: PublicLookupConsent?,
    ): Int {
        synchronizeCalled = true
        receivedActionsPerSync = actionsPerSync
        receivedBlockDownload = blockDownload
        receivedPublicLookup = publicLookup
        delay(syncDelayMs)
        syncFailure?.let { throw it }
        return reached
    }

    override suspend fun progress(): SyncProgress? = progress

    override suspend fun syncedHeight(accountIds: List<Int>): Int? {
        // The read before the sync only guards the target; the height fixtures are about the read after it.
        if (!synchronizeCalled) return heightBeforeSync
        heightFailure?.let { throw it }
        return localHeight
    }

    override fun onStart() = Unit

    override fun onFinish() = Unit
}

private data class LogRecord(val message: String, val throwable: Throwable?)

private class CapturingLogWriter : LogWriter() {
    val records = mutableListOf<LogRecord>()

    override fun log(
        severity: Severity,
        message: String,
        tag: String,
        throwable: Throwable?,
    ) {
        records += LogRecord(message, throwable)
    }
}
