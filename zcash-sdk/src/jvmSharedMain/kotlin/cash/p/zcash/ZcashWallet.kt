package cash.p.zcash

import co.touchlab.kermit.Logger
import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.Duration
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.FlowCollector
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

private const val DEFAULT_ACTIONS_PER_SYNC = 10_000
private const val DEFAULT_TRANSPARENT_LIMIT = 100
private const val DEFAULT_CHECKPOINT_AGE = 10_000
private const val DEFAULT_GAP_LIMIT = 20
private const val DEFAULT_DISCOVERY_CONCURRENCY = 8
private const val PROGRESS_SAMPLE_MS = 250L
/** Healthy servers differ by a few blocks; the app's selector already admits up to nine of lag. */
private const val STALE_TIP_TOLERANCE = 10
private const val MEMPOOL_POLL_MS = 500L
private const val SPEND_AUTH_SIGNATURE_SIZE = 64

/** What the native side takes and returns instead of a [PublicLookupConsent] nobody gave. */
private const val NO_CONSENT = 0L
private val logger = Logger.withTag("ZEC")

private fun PublicLookupConsent?.toNative(): Long = this?.setting ?: NO_CONSENT

private fun PrivateLookupConfig.requireFor(network: ZcashNetwork) =
    require(mode == PrivateLookupMode.OFF || network == ZcashNetwork.MAIN) {
        "Private lookup is available on Mainnet only"
    }

internal interface SyncBackend {
    val cancelRequested: Boolean

    suspend fun latestHeight(): Int

    /** The height the sync went to: below [target] when the private lookup server is behind it. */
    suspend fun synchronize(
        accountIds: List<Int>,
        target: Int,
        actionsPerSync: Int,
        transparentLimit: Int,
        checkpointAge: Int,
        blockDownload: BlockDownload,
        publicLookup: PublicLookupConsent?,
    ): Int

    suspend fun progress(): SyncProgress?

    suspend fun syncedHeight(accountIds: List<Int>): Int?

    fun onStart()

    fun onFinish()
}

internal fun syncFlow(
    accountIds: List<Int>,
    actionsPerSync: Int,
    transparentLimit: Int,
    checkpointAge: Int,
    blockDownload: BlockDownload,
    mutex: Mutex,
    backend: SyncBackend,
    publicLookup: PublicLookupConsent? = null,
): Flow<SyncState> {
    var consent = publicLookup
    return flow {
        // The user agreed to one sync, and this flow may be collected again.
        val agreed = consent.also { consent = null }
        emit(SyncState.Connecting)
        val target = try {
            backend.latestHeight().also { target -> checkTargetNotStale(target, accountIds, backend) }
        } catch (error: CancellationException) {
            throw error
        } catch (error: Throwable) {
            val failure = error.withStage(SyncStage.TARGET)
            logSyncFailure(failure)
            throw failure
        }
        mutex.withLock {
            backend.onStart()
            val result = try {
                runNativeSync(
                    accountIds,
                    target,
                    actionsPerSync,
                    transparentLimit,
                    checkpointAge,
                    blockDownload,
                    agreed,
                    backend,
                )
            } finally {
                backend.onFinish()
            }
            val terminal = emitTerminalState(accountIds, target, result, backend)
            logSyncTerminal(terminal, target, result.madeProgress)
        }
    }.distinctUntilChanged()
}

/** A backend re-syncing from scratch answers a tip far below what this wallet has already scanned. */
private suspend fun checkTargetNotStale(target: Int, accountIds: List<Int>, backend: SyncBackend) {
    if (accountIds.isEmpty()) return
    val synced = backend.syncedHeight(accountIds) ?: return
    if (target + STALE_TIP_TOLERANCE < synced) {
        throw ZcashException("Server network tip $target is behind the wallet's $synced")
    }
}

private data class NativeSyncResult(
    val reached: Int,
    val error: ZcashException?,
    val madeProgress: Boolean,
)

private suspend fun FlowCollector<SyncState>.runNativeSync(
    accountIds: List<Int>,
    target: Int,
    actionsPerSync: Int,
    transparentLimit: Int,
    checkpointAge: Int,
    blockDownload: BlockDownload,
    publicLookup: PublicLookupConsent?,
    backend: SyncBackend,
): NativeSyncResult = supervisorScope {
    val native = async {
        backend.synchronize(
            accountIds,
            target,
            actionsPerSync,
            transparentLimit,
            checkpointAge,
            blockDownload,
            publicLookup,
        )
    }
    var madeProgress = false
    while (native.isActive) {
        delay(PROGRESS_SAMPLE_MS)
        if (!native.isActive) break
        backend.progress()?.let { progress ->
            val current = boundedSyncHeight(progress.height, target)
            if (!madeProgress) {
                madeProgress = true
                logger.d {
                    "sync progress current=$current target=$target actionsPerSync=$actionsPerSync"
                }
            }
            emit(SyncState.Syncing(current, target))
        }
    }
    try {
        NativeSyncResult(native.await(), error = null, madeProgress)
    } catch (error: ZcashException) {
        NativeSyncResult(target, error.withStage(SyncStage.SCAN), madeProgress)
    }
}

private suspend fun FlowCollector<SyncState>.emitTerminalState(
    accountIds: List<Int>,
    target: Int,
    result: NativeSyncResult,
    backend: SyncBackend,
): SyncState {
    val state = terminalSyncState(result.error, backend.cancelRequested)
    if (state != SyncState.Synced) {
        emit(state)
        return state
    }
    if (accountIds.isEmpty()) {
        emit(SyncState.Synced)
        return SyncState.Synced
    }

    val height = try {
        backend.syncedHeight(accountIds)
    } catch (error: ZcashException) {
        return SyncState.Failed(error.withStage(SyncStage.ACCOUNT_HEIGHT)).also { emit(it) }
    }
    val reached = result.reached
    height?.let { emit(SyncState.Syncing(boundedSyncHeight(it, reached), reached)) }
    return completedSyncState(height, reached).also { emit(it) }
}

private fun boundedSyncHeight(height: Int, target: Int): Int = height.coerceAtMost(target)

private fun logSyncTerminal(state: SyncState, target: Int, madeProgress: Boolean) {
    when (state) {
        SyncState.Stopped -> logger.d { "sync cancelled target=$target" }
        SyncState.Synced -> if (madeProgress) logger.d { "sync completed target=$target" }
        is SyncState.Failed -> logSyncFailure(state.error, target)
        SyncState.Connecting,
        is SyncState.Syncing,
            -> Unit
    }
}

private fun logSyncFailure(error: Throwable, target: Int? = null) {
    val failure = error as? ZcashException
    val targetField = target?.let { " target=$it" }.orEmpty()
    logger.e { "sync failed stage=${failure?.stage} category=${failure?.category}$targetField" }
}

private fun Throwable.withStage(stage: SyncStage): ZcashException =
    if (this is ZcashException && this.stage != null) {
        this
    } else {
        ZcashException(message ?: toString(), cause = this, stage = stage)
    }

private fun completedSyncState(height: Int?, target: Int): SyncState = when {
    height == null -> SyncState.Failed(
        ZcashException("Sync completed without the requested accounts", stage = SyncStage.SCAN)
    )
    height >= target -> SyncState.Synced
    else -> SyncState.Failed(
        ZcashException("Sync ended at block $height before target $target", stage = SyncStage.SCAN)
    )
}

/**
 * A receive address chosen for the caller, with the coverage statement describing the same instant.
 */
public data class NextUnusedAddress(
    val address: String,
    val certified: Boolean,
    val gap: Int,
)

/**
 * How far an account's transparent address space has been swept.
 *
 * [certified] means no trim has landed since the walk that recorded [gap], the widest gap limit
 * ever walked. [trim] is the raw counter, which is what separates "a trim invalidated the walk"
 * from "trims keep landing".
 */
public data class TransparentCoverage(
    val certified: Boolean,
    val gap: Int,
    val trim: Long,
)

private fun Int.indexOrNull(): Int? = takeIf { it >= 0 }

private fun parseNextUnusedAddress(marshalled: String): NextUnusedAddress {
    val (address, certified, gap) = marshalled.split('\n')
    return NextUnusedAddress(address = address, certified = certified.toBoolean(), gap = gap.toInt())
}

private fun parseTransparentCoverage(marshalled: String): TransparentCoverage {
    val (certified, gap, trim) = marshalled.split('\n')
    return TransparentCoverage(
        certified = certified.toBoolean(),
        gap = gap.toInt(),
        trim = trim.toLong(),
    )
}

/**
 * One open wallet database.
 *
 * Opening the same path twice shares a single native connection pool, so a second wallet on
 * the same file is not a second wallet — keep one instance per path. [close] releases this
 * object; the pool stays open for the next open until [releaseDatabase].
 */
public class ZcashWallet private constructor(
    private val handle: Long,
    private val network: ZcashNetwork,
    syncBackendForTest: SyncBackend? = null,
) {

    @Volatile
    private var closed = false

    @Volatile
    private var cancelRequested = false

    @Volatile
    private var syncing = false

    private val nativeSyncBackend = object : SyncBackend {
        override val cancelRequested: Boolean
            get() = this@ZcashWallet.cancelRequested

        override suspend fun latestHeight(): Int = this@ZcashWallet.latestHeight()

        override suspend fun synchronize(
            accountIds: List<Int>,
            target: Int,
            actionsPerSync: Int,
            transparentLimit: Int,
            checkpointAge: Int,
            blockDownload: BlockDownload,
            publicLookup: PublicLookupConsent?,
        ): Int =
            withNative {
                ZcashJni.synchronize(
                    handle,
                    accountIds.toIntArray(),
                    target,
                    actionsPerSync,
                    transparentLimit,
                    checkpointAge,
                    false,
                    blockDownload.maxStreams,
                    blockDownload.bufferMegabytes,
                    publicLookup.toNative(),
                )
            }

        override suspend fun progress(): SyncProgress? =
            withNative { syncProgressOf(ZcashJni.syncProgress()) }

        override suspend fun syncedHeight(accountIds: List<Int>): Int? =
            this@ZcashWallet.syncedHeight(accountIds)

        override fun onStart() {
            this@ZcashWallet.cancelRequested = false
            syncing = true
        }

        override fun onFinish() {
            syncing = false
        }
    }

    private val syncBackend = syncBackendForTest ?: nativeSyncBackend

    /**
     * [key] is a seed phrase, a unified full viewing key, or a Sapling or transparent
     * extended key — never blank. A unified spending key is not accepted.
     *
     * A seed phrase or an imported spending-format key (`xprv`, a Sapling extended spending key)
     * yields a spending account, reported as `canSign = true`; every other key restores
     * watch-only (`canSign = false`). Only a seed phrase's spending key can currently be
     * derived on demand, with [ZcashSdk.deriveSpendingKey].
     *
     * [passphrase] is the BIP-39 passphrase (the "25th word") and applies to a seed phrase
     * only; the same passphrase must be passed to [ZcashSdk.deriveSpendingKey], otherwise
     * signing derives a key for a different wallet.
     */
    public suspend fun restoreAccount(
        name: String,
        key: String,
        birthHeight: Int = 0,
        pools: PoolSet = PoolSet.ALL,
        accountIndex: Int = 0,
        passphrase: String? = null,
    ): Int {
        require(key.isNotBlank()) { "Restore key must not be blank" }
        return newAccount(name, key, passphrase, birthHeight, pools, accountIndex)
    }

    public suspend fun accounts(): List<AccountInfo> =
        withNative { parseAccounts(ZcashJni.listAccounts(handle)) }

    public suspend fun deleteAccount(id: Int): Unit = withNative { ZcashJni.deleteAccount(handle, id) }

    /** Makes [id] the account the native layer works with by default. */
    public suspend fun selectAccount(id: Int): Unit = withNative { ZcashJni.setAccount(handle, id) }

    /**
     * Later calls use [server]; calls already running keep the old one until they end. An invalid
     * URL throws [ZcashException] and the wallet keeps its previous server.
     */
    public suspend fun setServer(server: ServerConfig): Unit = withNative {
        ZcashJni.setServer(handle, server.url, server.type.id, server.transport.id, server.proxy)
    }

    /**
     * Later calls look things up as [config] says. Lookups already running under the old setting end,
     * and a sync that needed them fails: start it again. An invalid URL throws [ZcashException] and the
     * wallet keeps its previous setting.
     *
     * @throws IllegalArgumentException for a private mode outside [ZcashNetwork.MAIN].
     */
    public suspend fun setPrivateLookup(config: PrivateLookupConfig) {
        config.requireFor(network)
        withNative { ZcashJni.setPrivateLookup(handle, config.mode.id, config.url) }
    }

    /**
     * The user's agreement to look addresses up in public, to pass to one [sync] and the address
     * discovery around it. Get it when the user agrees and drop it afterwards. `null` when there is
     * nothing to agree to: lookups are public already ([PrivateLookupMode.OFF]).
     */
    public suspend fun publicLookupConsent(): PublicLookupConsent? =
        withNative { ZcashJni.publicLookupConsent(handle) }.takeIf { it != NO_CONSENT }?.let(::PublicLookupConsent)

    /**
     * Asks the wallet's server for the details of [id]'s transaction [txid] in any
     * [PrivateLookupMode], which tells that server that the transaction is the wallet's. Throws
     * [ZcashException], without a request, when the wallet has no such transaction.
     */
    public suspend fun fetchDetailsPublicly(id: Int, txid: String): Unit =
        withNative { ZcashJni.fetchDetailsPublicly(handle, id, txid) }

    /**
     * False once a sync found the server refusing post-quantum lookups: payments to the
     * post-quantum address are then not seen. [setServer] lets the next sync ask again. Always true
     * with a private lookup, which does not need that server for them.
     */
    public suspend fun postQuantumHistoryAvailable(): Boolean =
        withNative { ZcashJni.postQuantumHistoryAvailable(handle) }

    /**
     * Balance of [id], split into spendable and pending value.
     *
     * A note counts as available once it is [confirmations] blocks deep in the locally
     * scanned chain — the same cutoff a spend of it would have to clear.
     */
    public suspend fun balance(id: Int, confirmations: Int): PoolBalance {
        require(confirmations >= 0) { "Confirmations must not be negative: $confirmations" }
        return withNative { ZcashJni.balance(handle, id, confirmations).toPoolBalance() }
    }

    public suspend fun addresses(id: Int): Addresses =
        withNative { parseAddresses(ZcashJni.accountAddresses(handle, id)) }

    /**
     * Stores the post-quantum address of [id], an account restored before the SDK derived one,
     * and returns it; `null` for an account not made from a seed phrase. [seed] is the
     * account's 64-byte BIP-39 seed: it is only checked and derived from, never stored, and a
     * seed of another wallet fails with [ZcashException.seedMismatch]. Repeating is harmless.
     */
    public suspend fun registerPostQuantumKey(id: Int, seed: ByteArray): String? =
        withNative { ZcashJni.registerPostQuantumKey(handle, id, seed) }

    /** The unified full viewing key of [id], covering every pool the account holds keys for. */
    public suspend fun viewingKey(id: Int): String =
        withNative { ZcashJni.accountUfvk(handle, id) }

    /**
     * A fresh transparent address of [id] for one-time use, or `null` when the account has no
     * transparent key. The address [addresses] reports stays where it is.
     */
    public suspend fun nextTransparentAddress(id: Int): String? =
        withNative { ZcashJni.nextTransparentAddress(handle, id) }

    /**
     * The lowest receive-scope address of [id] above [minIndexExclusive] the SDK has no history for
     * and that is not in [excluded], or `null` when the account has no transparent key.
     *
     * [excluded] is a caller contract: an address handed out and not yet paid to has no history,
     * so only the caller's list keeps it out of the answer. The address [addresses] reports stays
     * where it is.
     */
    public suspend fun nextUnusedTransparentAddress(
        id: Int,
        excluded: List<String>,
        minIndexExclusive: Int? = null,
    ): NextUnusedAddress? {
        // The highest non-hardened index is Int.MAX_VALUE, so a floor there leaves nothing above it.
        require(minIndexExclusive == null || minIndexExclusive in 0 until Int.MAX_VALUE) {
            "Index floor must be in 0 until ${Int.MAX_VALUE}: $minIndexExclusive"
        }
        return withNative {
            ZcashJni.nextUnusedTransparentAddress(
                handle,
                id,
                excluded.joinToString("\n"),
                minIndexExclusive ?: -1,
            )?.let(::parseNextUnusedAddress)
        }
    }

    /** The highest receive-scope index stored for [id], used or not, or `null` when none is. */
    public suspend fun highestStoredTransparentAddressIndex(id: Int): Int? =
        withNative { ZcashJni.highestStoredTransparentAddressIndex(handle, id).indexOrNull() }

    /** The highest receive-scope index of [id] with history in the local database, or `null` if none has. */
    public suspend fun highestUsedTransparentAddressIndex(id: Int): Int? =
        withNative { ZcashJni.highestUsedTransparentAddressIndex(handle, id).indexOrNull() }

    /**
     * Stores every receive-scope address of [id] above the highest stored index through [index], in
     * one transaction, so sync polls them. Returns how many were created; 0 when they exist already.
     */
    public suspend fun reserveTransparentAddressesThrough(id: Int, index: Int): Int {
        require(index >= 0) { "Index must not be negative: $index" }
        return withNative { ZcashJni.reserveTransparentAddressesThrough(handle, id, index) }
    }

    /** How far [id]'s transparent address space has been swept. Allocates nothing. */
    public suspend fun transparentCoverage(id: Int): TransparentCoverage =
        withNative { parseTransparentCoverage(ZcashJni.transparentCoverage(handle, id)) }

    /**
     * Unspent value at [address] in zatoshi, as of the last sync — nothing is fetched here.
     *
     * Addresses outside [id] are simply worth nothing, not an error.
     */
    public suspend fun transparentBalance(id: Int, address: String): Long {
        require(address.isNotBlank()) { "Address must not be blank" }
        return withNative { ZcashJni.transparentBalance(handle, id, address) }
    }

    /**
     * The receive-scope derivation index of [address] when it is one of [id]'s own transparent addresses the SDK
     * has stored, or `null` otherwise. Reads the address table only: nothing is derived or fetched.
     */
    public suspend fun transparentAddressIndex(id: Int, address: String): Int? {
        require(address.isNotBlank()) { "Address must not be blank" }
        return withNative { ZcashJni.transparentAddressIndex(handle, id, address).indexOrNull() }
    }

    /**
     * Re-derives the transparent addresses [id] handed out before it was restored and stores those
     * the server knows a transaction for. A restore keeps the keys but not the address rows, so
     * money received on a one-time address stays invisible until this runs. Returns how many
     * addresses were added; it stops once it passes [gapLimit] unused addresses in a row.
     *
     * [concurrency] is how many candidates are probed at once over the one server connection;
     * values outside `1..32` are brought into range by the SDK. [publicLookup] is that of [sync].
     */
    public suspend fun discoverTransparentAddresses(
        id: Int,
        gapLimit: Int = DEFAULT_GAP_LIMIT,
        concurrency: Int = DEFAULT_DISCOVERY_CONCURRENCY,
        publicLookup: PublicLookupConsent? = null,
    ): Int {
        val endHeight = latestHeight()
        return withNative {
            ZcashJni.discoverTransparentAddresses(
                handle, id, endHeight, gapLimit, concurrency, publicLookup.toNative(),
            )
        }
    }

    /**
     * Probes every index in `[fromIndex, toIndex)` of both of [id]'s transparent scopes, with no gap
     * limit, and stores those the server knows a transaction for, as [discoverTransparentAddresses]
     * does. Returns how many stored addresses in that range have history — read back after the
     * walk, so retrying a range that failed half-way reports its full count. [publicLookup] is that of
     * [sync].
     */
    public suspend fun discoverTransparentAddressRange(
        id: Int,
        fromIndex: Int,
        toIndex: Int,
        concurrency: Int = DEFAULT_DISCOVERY_CONCURRENCY,
        publicLookup: PublicLookupConsent? = null,
    ): Int {
        require(fromIndex in 0 until toIndex) {
            "Range [$fromIndex, $toIndex) must be non-empty and non-negative"
        }
        val endHeight = latestHeight()
        return withNative {
            ZcashJni.discoverTransparentAddressRange(
                handle, id, endHeight, fromIndex, toIndex, concurrency, publicLookup.toNative(),
            )
        }
    }

    /**
     * A conservative lower bound on what one transaction of [id] can spend using only [pools], in zatoshi.
     *
     * Not the exact maximum: the amount stays fundable for a recipient in any pool but Sapling, so a send
     * that stays inside [pools] can afford slightly more. Sapling is not added to the other pools but
     * compared with them, and the larger amount returned: one transaction does not spend both (ZIP 219).
     * A Sapling recipient is paid only from Sapling and may get less than this amount: use [maxSendable].
     */
    public suspend fun maxSpendable(id: Int, pools: PoolSet, confirmations: Int): Long {
        require(confirmations >= 0) { "Confirmations must not be negative: $confirmations" }
        return withNative { ZcashJni.maxSpendable(handle, id, confirmations, pools.mask) }
    }

    /** Transactions already written to the local database — a sync is what adds new ones. */
    public suspend fun transactions(id: Int): List<Transaction> =
        withNative { parseTransactions(ZcashJni.listTransactions(handle, id)) }

    /** Chain tip as the configured server reports it. */
    public suspend fun latestHeight(): Int = withNative { ZcashJni.latestHeight(handle) }

    /**
     * Builds an unsigned package for [recipients]. Account-scoped, like [balance] and [addresses].
     *
     * With a [Recipient.opReturn] there is one recipient, a positive amount and no device signer, or it is an
     * [IllegalArgumentException]; a package that came out without that very text is a [ZcashException].
     */
    public suspend fun prepare(
        account: Int,
        recipients: List<Recipient>,
        options: PaymentOptions = PaymentOptions(),
    ): PreparedTransaction {
        // The caller may change its list while this suspends: the checks and the package read one copy.
        val payees = recipients.toList()
        val opReturn = requestedOpReturn(payees, options)
        val prepared = withNative {
            val bytes = ZcashJni.prepare(
                handle,
                account,
                encodeRecipients(payees),
                options.sourcePools.mask.toByte(),
                options.recipientPaysFee,
                options.smartTransparent,
                options.confirmations,
                options.hardwareSigning,
                options.externalPcztSigning,
            )
            PreparedTransaction(bytes)
        }
        if (opReturn != null) requireOpReturn(opReturn, plan(prepared))
        return prepared
    }

    /**
     * What sending all spendable ZEC in [options] to [address] delivers; zero if it cannot pay the fee.
     * From NU8 on Sapling and the other pools are compared, not added up: [MaxSendable.sourcePools] says
     * which of them the quote is for. Plans with `smartTransparent = false`, so the quote replays
     * identically via `prepare(amount + fee, options.copy(sourcePools = max.sourcePools ?:
     * options.sourcePools, recipientPaysFee = true, smartTransparent = false))`.
     *
     * With [opReturn] the quote is for a payment that carries this [Recipient.opReturn], under its limits:
     * transparent funds only, a P2PKH or TEX [address], no device signer.
     */
    public suspend fun maxSendable(
        account: Int,
        address: String,
        memo: String? = null,
        options: PaymentOptions = PaymentOptions(),
        pools: PoolSet? = null,
        opReturn: String? = null,
    ): MaxSendable {
        if (opReturn != null) requireSoftwareSigning(options)
        val recipient = Recipient(address, 0L, pools = pools, memo = memo, opReturn = opReturn)
        return withNative {
            parseMaxSendable(
                ZcashJni.maxSendable(
                    handle,
                    account,
                    encodeRecipients(listOf(recipient)),
                    options.sourcePools.mask.toByte(),
                    options.confirmations,
                    options.hardwareSigning,
                    options.externalPcztSigning,
                )
            )
        }
    }

    /**
     * The amount a Shield of [source] into the own [address] pays with `recipientPaysFee = true`, the fee
     * included; zero when nothing is worth shielding. Within the relay size and, for post-quantum coins,
     * the 38 most economic ones.
     */
    public suspend fun shieldingAmount(
        account: Int,
        source: Pool,
        address: String,
        options: PaymentOptions = PaymentOptions(),
    ): Long {
        require(source == Pool.TRANSPARENT || source == Pool.POST_QUANTUM) {
            "Only transparent or post-quantum coins are shielded: $source"
        }
        val max = maxSendable(
            account,
            address,
            options = options.copy(sourcePools = PoolSet.of(source)),
            pools = withNative { shieldedPoolsOf(address) },
        )
        return if (max.amount > 0) max.amount + max.fee else 0
    }

    /** From NU8 on a unified address with Sapling and no Orchard may be paid in public, unless told to use Sapling. */
    private fun shieldedPoolsOf(address: String): PoolSet? {
        if (ZcashSdk.addressKind(address, network) != ZcashAddressKind.UNIFIED) return null
        val receivers = ZcashSdk.addressReceivers(address, network)
        return PoolSet.of(Pool.SAPLING).takeIf { receivers.hasSapling && !receivers.hasOrchard }
    }

    /** ZIP-317 marginal fee at [targetHeight]: a transaction built now targets [latestHeight] + 1. */
    public suspend fun feePerAction(targetHeight: Int): Long {
        require(targetHeight >= 0) { "Target height must not be negative: $targetHeight" }
        return withNative { ZcashJni.feePerAction(handle, targetHeight) }
    }

    /** What [transaction] would spend and send, without signing or broadcasting it. */
    public suspend fun plan(transaction: PreparedTransaction): TransactionPlan =
        withNative { parseTransactionPlan(ZcashJni.transactionPlan(handle, transaction.bytes)) }

    /**
     * Signs [transaction] on behalf of [account].
     *
     * [transaction] must be the one [plan] was called on, built for [account] and for the same
     * set of pools: the signer checks each pool separately and rejects a bundle whose spends the
     * key does not cover. [spendingKey] must belong to [account]; see [send] for the
     * key-handling contract. [pqSeed], the account's 64-byte BIP-39 seed, is needed only when
     * [transaction] spends post-quantum coins: without it, or with another wallet's seed, the
     * signer fails with [ZcashException.postQuantumKeyRequired] and signs nothing.
     */
    public suspend fun sign(
        account: Int,
        transaction: PreparedTransaction,
        spendingKey: ByteArray,
        pqSeed: ByteArray? = null,
    ): PreparedTransaction = withNative {
        PreparedTransaction(
            ZcashJni.signTransaction(handle, account, transaction.bytes, spendingKey, pqSeed),
        )
    }

    /**
     * The final wire-format transaction bytes, ready for [broadcast]. A payment to a TEX address
     * from a shielded pool is two transactions and is refused here: broadcast its package instead.
     */
    public suspend fun extract(transaction: PreparedTransaction): ByteArray =
        withNative { ZcashJni.extractTransaction(transaction.bytes) }

    /**
     * The JSON payload an external signer (e.g. Trezor) needs to review and sign [transaction]'s
     * transparent bundle. [transaction] must come from a [prepare] with `hardwareSigning = true`.
     *
     * Stateless: only this wallet's own [network] is used, no account and no database access.
     */
    public suspend fun transparentSigningRequest(transaction: PreparedTransaction): TransparentSigningRequest =
        withNative {
            parseTransparentSigningRequest(ZcashJni.transparentSigningRequest(network.coin, transaction.bytes))
        }

    /**
     * Applies device-produced ECDSA signatures to [transaction]'s transparent inputs and
     * finalizes them, ready for [extract].
     *
     * [indices] and [sigs] are parallel arrays: `sigs[i]` signs the transparent input at
     * `indices[i]`. Structural mistakes — mismatched sizes, a negative or duplicate index, an
     * empty signature — are rejected here, before the native call; DER and sighash validity stay
     * native.
     */
    public suspend fun applyTransparentSignatures(
        transaction: PreparedTransaction,
        indices: IntArray,
        sigs: Array<ByteArray>,
    ): PreparedTransaction {
        require(indices.size == sigs.size) {
            "indices and sigs must have the same size: ${indices.size} != ${sigs.size}"
        }
        require(indices.none { it < 0 }) { "indices must not contain a negative index" }
        require(indices.toSet().size == indices.size) { "indices must not contain a duplicate index" }
        require(sigs.none { it.isEmpty() }) { "sigs must not contain an empty signature" }
        return withNative {
            PreparedTransaction(ZcashJni.applyTransparentSignatures(transaction.bytes, indices, sigs))
        }
    }

    /**
     * Adds the zero-knowledge proofs to [transaction], which must come from a [prepare] with
     * `externalPcztSigning = true`. Needs no spending key and no network.
     */
    public suspend fun proveForExternalSigner(transaction: PreparedTransaction): PreparedTransaction =
        withNative { PreparedTransaction(ZcashJni.proveTransaction(transaction.bytes)) }

    /**
     * What an external device needs to review and sign [transaction], with every path under the
     * device's ZIP-32/BIP-44 account [accountIndex]. Stateless, like [transparentSigningRequest].
     */
    public suspend fun externalSigningView(
        transaction: PreparedTransaction,
        accountIndex: Int,
    ): ExternalSigningView {
        require(accountIndex >= 0) { "Account index must not be negative: $accountIndex" }
        return withNative {
            parseExternalSigningView(ZcashJni.externalSigningView(network.coin, transaction.bytes, accountIndex))
        }
    }

    /**
     * Applies the device's [signatures] to [transaction] and finalizes it, ready for [extract].
     * Every signature is verified natively; each action or input to sign needs exactly one.
     */
    public suspend fun applyExternalSignatures(
        transaction: PreparedTransaction,
        signatures: ExternalSignatures,
    ): PreparedTransaction {
        val all = signatures.orchard + signatures.ironwood
        require((all.keys + signatures.transparent.keys).none { it < 0 }) { "Signature indices must not be negative" }
        require(all.values.all { it.size == SPEND_AUTH_SIGNATURE_SIZE }) {
            "Orchard and Ironwood signatures must be $SPEND_AUTH_SIGNATURE_SIZE bytes"
        }
        require(signatures.transparent.values.none { it.isEmpty() }) { "Transparent signatures must not be empty" }
        return withNative {
            PreparedTransaction(
                ZcashJni.applyExternalSignatures(
                    transaction.bytes,
                    signatures.orchard.keys.toIntArray(),
                    signatures.orchard.values.toTypedArray(),
                    signatures.ironwood.keys.toIntArray(),
                    signatures.ironwood.values.toTypedArray(),
                    signatures.transparent.keys.toIntArray(),
                    signatures.transparent.values.toTypedArray(),
                ),
            )
        }
    }

    /**
     * Reserves wallet-owned inputs before a caller broadcasts, reading the chain tip only when the
     * tx spends this account's inputs. Idempotent for the same tx.
     * Pass `requireOwnInputs = false` for a transaction of unknown origin: it then reserves nothing
     * instead of being refused for spending no input of this account.
     */
    public suspend fun reserveForBroadcast(
        account: Int,
        rawTransaction: ByteArray,
        requireOwnInputs: Boolean = true,
    ): Unit = withNative {
        ZcashJni.reserveForBroadcast(handle, account, rawTransaction, requireOwnInputs)
    }

    /**
     * Remembers the [addresses] [rawTransaction] pays, so history shows them instead of the single
     * receiver the chain reveals. Only a send from this device can know them: a restored wallet cannot.
     */
    public suspend fun rememberSentAddresses(
        account: Int,
        rawTransaction: ByteArray,
        addresses: List<String>,
    ): Unit {
        require(addresses.none(String::isBlank)) { "Sent addresses must not be blank" }
        withNative { ZcashJni.rememberSentAddresses(handle, account, rawTransaction, encodeAddresses(addresses)) }
    }

    /**
     * Reserves [signedPackage]'s inputs and returns its txid. With a [summary] the reservation makes
     * no network call, and the wallet keeps the send and resends it until it is mined or proven never
     * mined. Reserving the same package again changes nothing. A payment to a TEX address is two
     * transactions, both always kept; its txid is the second one's.
     */
    public suspend fun reserveForBroadcast(
        account: Int,
        signedPackage: PreparedTransaction,
        summary: SendSummary? = null,
    ): String {
        requireSignedPackage(signedPackage)
        return withNative {
            ZcashJni.reservePackageForBroadcast(handle, account, signedPackage.bytes, encodeSendSummary(summary))
        }
    }

    /**
     * Reserves [signedPackage] as the package [reserveForBroadcast] does and broadcasts it, both
     * transactions of a payment to a TEX address. A kept send the node has not accepted yet is
     * [BroadcastStatus.QUEUED], which is sent, not failed, unless the node refused it for good.
     */
    public suspend fun broadcast(
        account: Int,
        signedPackage: PreparedTransaction,
        height: Int,
        summary: SendSummary? = null,
    ): BroadcastResult {
        requireSignedPackage(signedPackage)
        require(height > 0) { "Height must be positive: $height" }
        return withNative {
            parseBroadcastResult(
                ZcashJni.broadcastPackage(handle, account, height, signedPackage.bytes, encodeSendSummary(summary)),
            )
        }
    }

    /** Hands [rawTransaction] to the node and reports its verdict without interpreting it. */
    public suspend fun broadcast(
        account: Int,
        rawTransaction: ByteArray,
        height: Int,
        requireOwnInputs: Boolean = true,
    ): BroadcastResult = withNative {
        parseBroadcastResult(
            ZcashJni.broadcastTransaction(handle, account, height, rawTransaction, requireOwnInputs),
        )
    }

    /**
     * The full send path: prepare, plan (for its height), sign, broadcast. Returns the txid, also
     * when the send is queued: the wallet then resends it until it is mined or proven never mined.
     * A [Recipient.opReturn] is under the limits of [prepare], and is never signed without its text.
     *
     * [spendingKey] must cover every pool [account] holds a viewing key for: a key from
     * another seed or account index, and a partial key missing one of the account's pools,
     * are both rejected rather than signing part of the transaction. The SDK stores no
     * spending key, so holding, passing and wiping these bytes is the caller's job; the same
     * holds for [pqSeed], passed on to [sign].
     */
    public suspend fun send(
        account: Int,
        recipients: List<Recipient>,
        spendingKey: ByteArray,
        options: PaymentOptions = PaymentOptions(),
        pqSeed: ByteArray? = null,
    ): String {
        // The caller may change its list while signing suspends: prepare and the summary read one copy.
        val payees = recipients.toList()
        val prepared = prepare(account, payees, options)
        val plan = plan(prepared)
        val signed = sign(account, prepared, spendingKey, pqSeed)
        val result = broadcast(account, signed, plan.height, signedSummary(payees, plan, options))
        if (!result.accepted) {
            throw ZcashException("Broadcast rejected (${result.errorCode}): ${result.message}")
        }
        return result.message
    }

    /** Where the Orchard → Ironwood migration currently stands for [account]. */
    public suspend fun migrationStatus(account: Int): MigrationStatus =
        withNative { parseMigrationStatus(ZcashJni.migrationStatus(handle, account)) }

    /**
     * Runs one step of the migration, signing and broadcasting on its own.
     *
     * The protocol moves one note per transaction, so the caller repeats this until the
     * reported phase is [MigrationPhase.COMPLETE] and paces the loop itself.
     *
     * [spendingKey] must belong to [account]; see [send] for the key-handling contract.
     */
    public suspend fun migrationStep(account: Int, spendingKey: ByteArray): MigrationStep =
        withNative { parseMigrationStep(ZcashJni.migrationStep(handle, account, spendingKey)) }

    /**
     * Scans [accountIds] up to the current chain tip.
     *
     * The native sync is one blocking call, so cancelling collection of this flow does not
     * stop it — only [cancelSync] does, and it stops whichever sync is running process-wide.
     * An empty [accountIds] is nothing to do and completes as [SyncState.Synced].
     *
     * With [publicLookup] this sync asks the wallet's server about addresses in public, once: collected
     * again, or after the setting has changed, the lookup is private. A failed private
     * lookup of addresses ends the sync before shielded blocks are scanned, see
     * [ZcashException.privateLookupFailure].
     */
    public fun sync(
        accountIds: List<Int>,
        actionsPerSync: Int = DEFAULT_ACTIONS_PER_SYNC,
        transparentLimit: Int = DEFAULT_TRANSPARENT_LIMIT,
        checkpointAge: Int = DEFAULT_CHECKPOINT_AGE,
        blockDownload: BlockDownload = BlockDownload(),
        publicLookup: PublicLookupConsent? = null,
    ): Flow<SyncState> = syncFlow(
        accountIds = accountIds,
        actionsPerSync = actionsPerSync,
        transparentLimit = transparentLimit,
        checkpointAge = checkpointAge,
        blockDownload = blockDownload,
        mutex = ZcashSdk.syncMutex,
        backend = syncBackend,
        publicLookup = publicLookup,
    )

    /**
     * Stops the running sync, whichever wallet started it: rlz cancels globally. Only the wallet
     * that asked reports [SyncState.Stopped]; another wallet's sync ends as [SyncState.Failed].
     */
    public suspend fun cancelSync() {
        cancelRequested = true
        withContext(Dispatchers.IO) { mapNativeError { ZcashJni.cancelSync() } }
    }

    /**
     * Unconfirmed transactions the configured server sees, for every account of this wallet.
     *
     * The subscription is process-wide, so a second collection while one is running fails.
     * Nothing here is written to the database: these events live only as long as they are
     * collected. Collection ends when the native run does — cleanly on [stopMempool], with a
     * [ZcashException] when reading failed — and leaving the flow always stops the run.
     */
    public fun mempool(): Flow<MempoolEvent> = flow {
        withNative { ZcashJni.mempoolStart(handle) }
        try {
            while (true) {
                val json = withNative { ZcashJni.mempoolNext(MEMPOOL_POLL_MS) } ?: continue
                emit(parseMempoolEvent(json) ?: break)
            }
        } finally {
            withContext(NonCancellable) { stopMempool() }
        }
    }

    /** Stops the subscription, returning only after the native reader has actually stopped. */
    public suspend fun stopMempool() {
        withContext(Dispatchers.IO) { mapNativeError { ZcashJni.mempoolStop() } }
    }

    /** Releases the handle. Calling it again, or any other method afterwards, is safe. */
    public suspend fun close() {
        if (closed) return
        if (syncing) cancelSync()
        stopMempool()
        closed = true
        withContext(Dispatchers.IO) { mapNativeError { ZcashJni.close(handle) } }
    }

    private suspend fun newAccount(
        name: String,
        key: String,
        passphrase: String?,
        birthHeight: Int,
        pools: PoolSet,
        accountIndex: Int,
    ): Int {
        // Only these pools carry viewing keys; Ironwood and post-quantum ride on them.
        require(listOf(Pool.TRANSPARENT, Pool.SAPLING, Pool.ORCHARD).any { it in pools }) {
            "An account needs a transparent, Sapling or Orchard pool"
        }
        return withNative {
            ZcashJni.newAccount(handle, name, key, passphrase, birthHeight, pools.mask, accountIndex)
        }
    }

    private fun requireSignedPackage(signedPackage: PreparedTransaction) {
        require(signedPackage.bytes.isNotEmpty()) { "Signed package must not be empty" }
    }

    /** The height every synced account has reached, so [SyncState.Synced] reports the real tip. */
    private suspend fun syncedHeight(accountIds: List<Int>): Int? =
        accounts().filter { it.id in accountIds }.minOfOrNull { it.height }

    private suspend fun <T> withNative(block: () -> T): T = withContext(Dispatchers.IO) {
        if (closed) throw ZcashException("Wallet is closed")
        mapNativeError(block)
    }

    public companion object {

        internal fun forSyncTest(backend: SyncBackend): ZcashWallet =
            ZcashWallet(0, ZcashNetwork.MAIN, backend)

        /**
         * [ZcashSdk.initialize] must have run first.
         *
         * [dbKey] is the SQLCipher raw key: exactly 32 bytes, or `null` to leave the database
         * unencrypted. The SDK neither generates, derives, nor stores it — supplying and keeping
         * it is the caller's job. A lost key means rescanning from the account birthday height.
         *
         * @throws IllegalArgumentException for a private [privateLookup] outside [ZcashNetwork.MAIN].
         */
        public suspend fun open(
            dbPath: String,
            network: ZcashNetwork,
            server: ServerConfig,
            dbKey: ByteArray? = null,
            privateLookup: PrivateLookupConfig = PrivateLookupConfig(),
        ): ZcashWallet = withContext(Dispatchers.IO) {
            privateLookup.requireFor(network)
            val handle = mapNativeError {
                ZcashJni.open(
                    dbPath,
                    dbKey,
                    network.coin,
                    server.url,
                    server.type.id,
                    server.transport.id,
                    server.proxy,
                    privateLookup.mode.id,
                    privateLookup.url,
                )
            }
            ZcashWallet(handle, network)
        }

        /**
         * Releases the database at [dbPath] so its files can be deleted. Call it after every wallet on
         * that path is closed and its calls have returned. False while a wallet on the path is still
         * open, or when connections were still in use after [timeout]: the files may then still be
         * held. A non-positive [timeout] does not wait.
         */
        public suspend fun releaseDatabase(dbPath: String, timeout: Duration): Boolean {
            // Nothing opened a wallet in this process, so no pool holds the files.
            if (!NativeLibrary.isLoaded) return true
            return withContext(Dispatchers.IO) {
                mapNativeError {
                    ZcashJni.releaseDatabase(dbPath, timeout.inWholeMilliseconds.coerceAtLeast(0))
                }
            }
        }
    }
}

/**
 * What [recipients] receive once signed: a recipient-paid fee comes off the requested total. A smart
 * transparent send pays its first recipient whatever its inputs leave after the fee.
 */
internal fun signedSummary(
    recipients: List<Recipient>,
    plan: TransactionPlan,
    options: PaymentOptions,
): SendSummary {
    if (options.smartTransparent) {
        // Its inputs are transparent, whose amounts the plan always carries.
        val inputs = plan.inputs.sumOf { checkNotNull(it.amount) }
        return SendSummary(listOf(recipients.first().address), inputs - plan.fee)
    }
    val fee = if (options.recipientPaysFee) plan.fee else 0L
    return SendSummary(recipients.map(Recipient::address), recipients.sumOf(Recipient::amount) - fee)
}

/** The text [recipients] ask for, `null` without one. Only a single payment signed in software carries a text. */
internal fun requestedOpReturn(recipients: List<Recipient>, options: PaymentOptions): String? {
    val opReturn = recipients.firstNotNullOfOrNull(Recipient::opReturn) ?: return null
    require(recipients.size == 1) { "A payment with an OP_RETURN text has one recipient: ${recipients.size}" }
    val amount = recipients.first().amount
    require(amount > 0) { "A payment with an OP_RETURN text must be positive: $amount" }
    requireSoftwareSigning(options)
    return opReturn
}

private fun requireSoftwareSigning(options: PaymentOptions) {
    require(!options.hardwareSigning && !options.externalPcztSigning) {
        "A payment with an OP_RETURN text is signed in software only"
    }
}

/** A swap deposit that lost its text is lost money, so such a [plan] never gets to the signer. */
internal fun requireOpReturn(opReturn: String, plan: TransactionPlan) {
    if (plan.opReturn != opReturn) {
        throw ZcashException("The prepared transaction does not carry the requested OP_RETURN text")
    }
}
