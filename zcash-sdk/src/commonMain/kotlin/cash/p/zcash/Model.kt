package cash.p.zcash

import kotlinx.serialization.Serializable

/**
 * One pool's unspent value in zatoshi, split by whether it can be spent yet.
 *
 * [changePending] is change coming back from own spends, [valuePending] is incoming payments.
 * [transparentGroups], set on [Pool.TRANSPARENT] only, counts the groups of available funds that
 * one transaction may not spend together; more than one once released TEX funds sit beside others.
 */
public data class Balance(
    val available: Long = 0L,
    val changePending: Long = 0L,
    val valuePending: Long = 0L,
    val locked: Long = 0L,
    val transparentGroups: Int = 0,
) {
    public val pending: Long get() = changePending + valuePending

    public val total: Long get() = available + locked + pending
}

/** Per-pool balances of a single account, in zatoshi. */
public data class PoolBalance(private val byPool: Map<Pool, Balance>) {

    public operator fun get(pool: Pool): Balance = byPool[pool] ?: Balance()

    public val available: Long get() = byPool.values.sumOf { it.available }

    public val locked: Long get() = byPool.values.sumOf { it.locked }

    public val total: Long get() = byPool.values.sumOf { it.total }

    public val shielded: Long get() = total - get(Pool.TRANSPARENT).total - get(Pool.POST_QUANTUM).total
}

/**
 * Every address type of one account. One account holds them all, so unified, sapling
 * and transparent never cost separate databases or separate chain scans.
 */
public data class Addresses(
    /**
     * The address to receive on: the Orchard receiver alone, the same as [orchard]. A key without Orchard
     * keeps the unified address of the pools it has; `null` for a standalone transparent or Sapling key.
     * Addresses shown by earlier versions also held the transparent and Sapling receivers and stay valid.
     */
    val unified: String?,
    val sapling: String?,
    val orchard: String?,
    val transparent: String?,
    val diversifierIndex: Int,
    /** The ZIP 333 post-quantum address; `null` for an account without a seed or before NU8. */
    val postQuantum: String? = null,
)

/** The kinds of address the SDK can decode. A UA is [UNIFIED] unless PQ-only. */
public enum class ZcashAddressKind {
    TRANSPARENT,
    SAPLING,
    UNIFIED,

    /** ZIP-320 transparent-source-only address. */
    TEX,

    /** ZIP-273 post-quantum-only unified address with no shielded receiver. */
    POST_QUANTUM,
}

/** Which receiver kinds a (possibly unified) address carries. */
public data class AddressReceivers(
    val hasTransparent: Boolean,
    val hasSapling: Boolean = false,
    val hasOrchard: Boolean = false,
)

public sealed interface SyncState {
    public data object Stopped : SyncState
    public data object Connecting : SyncState
    public data class Syncing(val current: Int, val target: Int) : SyncState
    public data object Synced : SyncState
    public data class Failed(val error: Throwable) : SyncState
}

/** Zcash network, in the coin numbering the native layer uses. */
public enum class ZcashNetwork(internal val coin: Byte) {
    MAIN(0),
    TEST(1),
    REGTEST(2),
    ZSA_REGTEST(3),
}

/** Lightwalletd speaks gRPC and Zebra speaks JSON-RPC; the URL alone does not say which. */
public enum class ServerType(internal val id: Byte) {
    LIGHTWALLETD(0),
    ZEBRA(1),
}

/** How the server is reached. Nym is not built into this SDK, so its transport id has no entry. */
public enum class Transport(internal val id: Byte) {
    DIRECT(0),
    TOR(1),
    PROXY(3),
}

public data class ServerConfig(
    val url: String,
    val type: ServerType = ServerType.LIGHTWALLETD,
    val transport: Transport = Transport.DIRECT,
    val proxy: String = "",
)

public const val DEFAULT_PRIVATE_LOOKUP_URL: String = "https://rpc.fastz.cash"

/** How the wallet looks up its transparent and post-quantum addresses and the details of its transactions. */
public enum class PrivateLookupMode(internal val id: Byte) {
    /** The wallet's server is asked by address and txid, so it learns which ones are the wallet's. */
    OFF(0),

    /**
     * The search server is asked, privately. The wallet's server is asked in public only what the user
     * agrees to: the addresses for one sync ([ZcashWallet.publicLookupConsent]), the details of one
     * transaction ([ZcashWallet.fetchDetailsPublicly]).
     */
    ON(1),
}

/**
 * The search server at [url] answers private lookups without learning what was asked. It is reached
 * over the [Transport] of the wallet's [ServerConfig]. A mode other than [PrivateLookupMode.OFF] is
 * for [ZcashNetwork.MAIN] only.
 */
public data class PrivateLookupConfig(
    val mode: PrivateLookupMode = PrivateLookupMode.OFF,
    val url: String = DEFAULT_PRIVATE_LOOKUP_URL,
)

/**
 * The user's agreement to show the wallet's server the wallet's addresses during one sync, see
 * [ZcashWallet.publicLookupConsent]. Void once [ZcashWallet.setPrivateLookup] changes the setting.
 */
public class PublicLookupConsent internal constructor(internal val setting: Long)

/** One account as the wallet database holds it. [height] is how far that account has synced. */
public data class AccountInfo(
    val id: Int,
    val name: String,
    val birthHeight: Int,
    val accountIndex: Int,
    val diversifierIndex: Int,
    val position: Int,
    val height: Int,
    val time: Long,
    val balance: Long,
    val hidden: Boolean,
    val enabled: Boolean,
    val internal: Boolean,
    val hardwareWallet: Boolean,
)

/** The last block a running sync reported. */
public data class SyncProgress(val height: Int, val time: Long)

/**
 * Limits of a sync's compact-block download over a direct lightwalletd connection: at most
 * [maxStreams] block streams open at once, and about [bufferMegabytes] MiB of blocks held ahead of
 * the scan (a target, not a hard cap: blocks that fill a gap at the head are still read). Values
 * below 1 are treated as 1. Tor and Zebra servers always use one stream.
 */
public data class BlockDownload(
    val maxStreams: Int = 16,
    val bufferMegabytes: Int = 128,
)

/**
 * One payment output. [pools] picks which pool receives it; `null` derives that from the address as ZIP 316
 * does: from NU8 on a unified address with Sapling and transparent receivers and no Orchard one is paid into
 * Sapling from Sapling funds and into its public transparent receiver from the others. [PoolSet.SHIELDED], or
 * [Pool.SAPLING] alone, refuses with [ZcashException.saplingPoolClosed] instead of paying that address publicly.
 *
 * A [memo] to the transparent receiver of a unified address fails with [ZcashException.memoNotAllowed]; to a
 * plain transparent address it is left out.
 *
 * [opReturn] is a text of 1 to 80 bytes in UTF-8 that the transaction carries in an OP_RETURN output: everyone
 * can read it on the chain. Such a payment is the only one of its transaction, is paid from transparent funds
 * alone and only to a P2PKH or TEX address, else it fails with [ZcashException.opReturnNotAllowed].
 */
public data class Recipient(
    val address: String,
    val amount: Long,
    val pools: PoolSet? = null,
    val memo: String? = null,
    val opReturn: String? = null,
) {
    init {
        val opReturnSize = opReturn?.encodeToByteArray()?.size
        require(opReturnSize == null || opReturnSize in 1..MAX_OP_RETURN_BYTES) {
            "An OP_RETURN text takes 1 to $MAX_OP_RETURN_BYTES bytes: $opReturnSize"
        }
    }
}

/** What nodes relay. */
private const val MAX_OP_RETURN_BYTES = 80

/** A payment with [Recipient.opReturn] is signed in software: [hardwareSigning] and [externalPcztSigning] stay off. */
public data class PaymentOptions(
    /**
     * What the payment may spend. From NU8 on it spends either Sapling alone or only the others (ZIP 219),
     * and with [Recipient.opReturn] only the transparent pool of these.
     */
    val sourcePools: PoolSet = PoolSet.ALL,
    val recipientPaysFee: Boolean = false,
    val smartTransparent: Boolean = false,
    val confirmations: Int = DEFAULT_CONFIRMATIONS,
    /** Forces a v5 (ZIP-244) transaction so an external hardware signer (e.g. Trezor) can sign it. */
    val hardwareSigning: Boolean = false,
    /**
     * Plans for a device that signs the PCZT field by field (e.g. Ledger): no Sapling, within the
     * device's limits, and the branch's own transaction version. A plan the device cannot sign
     * fails with [ZcashException.externalSigningRefusal] set.
     */
    val externalPcztSigning: Boolean = false,
) {
    init {
        require(confirmations >= 0) { "Confirmations must not be negative: $confirmations" }
        require(!(hardwareSigning && externalPcztSigning)) {
            "hardwareSigning and externalPcztSigning target different signers"
        }
    }
}

public const val DEFAULT_CONFIRMATIONS: Int = 10

/** Opaque, packed transaction state as it moves through prepare → plan → sign → extract → broadcast. */
@JvmInline
public value class PreparedTransaction(public val bytes: ByteArray)

public data class PlanInput(val pool: Pool, val amount: Long?, val assetName: String)

public data class PlanOutput(val pool: Pool, val amount: Long, val address: String, val assetName: String)

/** One entry of the local transaction history. [value] is signed: negative when funds leave. */
public data class Transaction(
    val id: Int,
    val txid: String,
    val height: Int,
    val time: Long,
    val value: Long,
    val memo: String?,
    val fee: Long,
    /** Sum of the notes this account received here, before change is netted out of [value]. */
    val totalReceived: Long,
    val isChange: Boolean,
    /** First output that is not ours; null until transaction details are fetched. */
    val recipient: String?,
    /** Net zatoshi per pool this account touched here; the values sum to [value]. */
    public val poolValues: Map<Pool, Long> = emptyMap(),
    /** A kept send proven never mined: nothing left the wallet. */
    val failed: Boolean = false,
    /** Why [recipient], [memo] and [fee] may be missing; null when they are not, or lookups are public. */
    val missingDetails: MissingDetails? = null,
)

/** Why a transaction has no details although lookups are private. */
public enum class MissingDetails(internal val code: String) {
    /** The next sync looks them up. */
    NOT_FETCHED_YET("notFetchedYet"),

    /** The private lookup failed; the next sync tries again. */
    FAILED("failed"),

    /** Only [ZcashWallet.fetchDetailsPublicly] gets them. */
    PUBLIC_ONLY("publicOnly"),

    /** As [PUBLIC_ONLY], and only the recipient is missing. */
    RECIPIENT_PUBLIC_ONLY("recipientPublicOnly"),
}

/** What [ZcashWallet.plan] reports before a transaction is signed or broadcast. */
public data class TransactionPlan(
    val height: Int,
    val inputs: List<PlanInput>,
    val outputs: List<PlanOutput>,
    val fee: Long,
    val canSign: Boolean,
    val canBroadcast: Boolean,
    /** 2 for a payment to a TEX address from a shielded pool: it goes through an ephemeral address. */
    val steps: Int = 1,
    /** The public text of the transaction's OP_RETURN output, which [outputs] leaves out. */
    val opReturn: String? = null,
)

/**
 * The JSON payload an external signer (e.g. Trezor) needs to review and sign a PCZT's
 * transparent bundle. Returned by [ZcashWallet.transparentSigningRequest].
 */
public data class TransparentSigningRequest(
    val txVersion: Int,
    val versionGroupId: Long,
    val consensusBranchId: Long,
    val expiryHeight: Int,
    val lockTime: Long,
    val shielded: ShieldedCounts,
    val inputs: List<TransparentSigningInput>,
    val outputs: List<TransparentSigningOutput>,
)

/** Shielded component counts, so the caller can refuse a bundle the device cannot sign. */
public data class ShieldedCounts(
    val saplingSpends: Int,
    val saplingOutputs: Int,
    val orchardActions: Int,
)

/** One transparent input of a [TransparentSigningRequest]. */
public data class TransparentSigningInput(
    val index: Int,
    val prevTxid: String,
    val prevIndex: Int,
    val value: Long,
    val sequence: Long,
    val scope: Int,
    val dindex: Int,
    val scriptPubkey: String,
)

/** One transparent output of a [TransparentSigningRequest]. [scope]/[dindex] are set only for change. */
public data class TransparentSigningOutput(
    val index: Int,
    val value: Long,
    val address: String,
    val isChange: Boolean,
    val scope: Int? = null,
    val dindex: Int? = null,
)

/**
 * What a device that signs a PCZT field by field (e.g. Ledger) needs, from
 * [ZcashWallet.externalSigningView]. Byte fields are hex; paths hold raw BIP-32/ZIP-32 indices
 * with the hardened bit (`0x8000_0000`) set.
 */
public data class ExternalSigningView(
    val txVersion: Int,
    val versionGroupId: Long,
    val consensusBranchId: Long,
    val fallbackLockTime: Long?,
    val expiryHeight: Int,
    val coinType: Int,
    val txModifiable: Int,
    val transparentInputs: List<ExternalTransparentInput>,
    val transparentOutputs: List<ExternalTransparentOutput>,
    val orchard: ExternalActionBundle?,
    /** Always null below transaction version 6. */
    val ironwood: ExternalActionBundle?,
)

public data class ExternalKeyDerivation(val pubkey: String, val seedFingerprint: String, val path: List<Long>)

public data class ExternalTransparentInput(
    val prevoutTxid: String,
    val prevoutIndex: Int,
    val sequence: Long?,
    val value: Long,
    val scriptPubkey: String,
    val sighashType: Int,
    val derivation: ExternalKeyDerivation,
)

/** [derivation] is set only on the wallet's own change output. */
public data class ExternalTransparentOutput(
    val value: Long,
    val scriptPubkey: String,
    val derivation: ExternalKeyDerivation?,
)

/** [signIndices] are the actions the device signs; the others are dummies the host signed already. */
public data class ExternalActionBundle(
    val actions: List<ExternalAction>,
    val flags: Int,
    /** Spends minus outputs, in zatoshi. */
    val valueBalance: Long,
    val anchor: String,
    val notePlaintextVersion: Int,
    val signIndices: List<Int>,
)

/** [recipientAddress] is the Orchard-only unified address the device shows for this output. */
public data class ExternalAction(
    val cvNet: String,
    val nullifier: String,
    val rk: String,
    val spendRecipient: String,
    val spendValue: Long,
    val spendRho: String,
    val spendRseed: String,
    val alpha: String,
    val seedFingerprint: String,
    val path: List<Long>,
    val cmx: String,
    val ephemeralKey: String,
    val encCiphertext: String,
    val outCiphertext: String,
    val recipient: String,
    val recipientAddress: String,
    val value: Long,
    val rseed: String,
    val rcv: String,
)

/**
 * A device's answers keyed by index: 64-byte spend authorization signatures per Orchard/Ironwood
 * action, and DER ‖ sighash type per transparent input, exactly as the device returns them.
 */
public class ExternalSignatures(
    public val orchard: Map<Int, ByteArray>,
    public val ironwood: Map<Int, ByteArray>,
    public val transparent: Map<Int, ByteArray>,
)

/** Why the external device cannot sign a payment; see [ZcashException.externalSigningRefusal]. */
public enum class ExternalSigningRefusal(internal val code: String) {
    SAPLING("sapling"),
    SHIELDED_RECIPIENTS("shielded-recipients"),
    TRANSPARENT_INPUTS("transparent-inputs"),
    TRANSPARENT_OUTPUTS("transparent-outputs"),
    ORCHARD_ACTIONS("orchard-actions"),
    IRONWOOD_ACTIONS("ironwood-actions"),
}

/**
 * Why a private lookup failed; see [ZcashException.privateLookupFailure]. Nothing was asked in public
 * instead: the user may agree to that for one sync, see [ZcashWallet.publicLookupConsent].
 */
public enum class PrivateLookupFailure(internal val code: String) {
    UNREACHABLE("unreachable"),
    BUSY("busy"),

    /** The search server has not caught up with the recent blocks. */
    BEHIND("behind"),

    /** The search server speaks a protocol this SDK does not know. */
    UPDATE_NEEDED("update-needed"),
    UNREADABLE("unreadable"),

    /** The search server follows another chain than the wallet's server. */
    WRONG_CHAIN("wrong-chain"),
}

/** Why a payment to a TEX address cannot be made now; see [ZcashException.texRefusal]. */
public enum class TexRefusal(internal val code: String) {
    /** Still syncing the wallet's own transactions: try again when the sync finishes. */
    EPHEMERAL_NOT_READY("ephemeral-not-ready"),

    /** Too many payments to TEX addresses wait to be mined: try again once one is. */
    TOO_MANY_PENDING("too-many-pending"),
    SINGLE_RECIPIENT("single-recipient"),

    /** A device cannot sign it: send from the transparent pool instead. */
    SOFTWARE_SIGNING("software-signing"),
    TRANSPARENT_KEY("transparent-key"),

    /** Another payment took the package's ephemeral address: prepare the payment again. */
    ADDRESS_TAKEN("address-taken"),
}

/**
 * The outcome of a finished sync. The native layer reports every failure — cancellation
 * included — through its error channel, so an absent error is the only success signal.
 */
internal fun terminalSyncState(error: Throwable?, cancelRequested: Boolean): SyncState = when {
    error == null -> SyncState.Synced
    cancelRequested -> SyncState.Stopped
    else -> SyncState.Failed(error)
}

/** Unpacks the native progress word: height in the high bits, block time in the low ones. */
internal fun syncProgressOf(packed: Long): SyncProgress? = when (packed) {
    0L -> null
    else -> SyncProgress(height = (packed ushr Int.SIZE_BITS).toInt(), time = packed and 0xFFFF_FFFFL)
}

/**
 * Where the Orchard → Ironwood migration stands. Notes are first split into standard
 * denominations ([MigrationPhase.SPLITTING]), then moved one at a time
 * ([MigrationPhase.MIGRATING]), so a single step never finishes the whole pool.
 */
public data class MigrationStatus(
    val phase: MigrationPhase,
    val standardNotes: Int,
    val nonStandardNotes: Int,
    val migratedNotes: Int,
)

public enum class MigrationPhase {
    SPLITTING,
    MIGRATING,
    COMPLETE,
}

/**
 * What one [ZcashWallet.migrationStep] did. [fee] is zero and [txid] null for the events
 * that broadcast nothing.
 */
public data class MigrationStep(
    val event: MigrationEvent,
    val fee: Long,
    val txid: String?,
    val status: MigrationStatus,
)

public enum class MigrationEvent {
    SPLIT_COMPLETE,
    MIGRATE_COMPLETE,
    COMPLETE,

    /** Nothing to do yet: the migration is waiting for its next anchor block. */
    NOTHING_TO_DO,
}

/**
 * The node's verdict on a broadcast. [message] is the txid unless [status] is
 * [BroadcastStatus.REJECTED]; then it is the node's reason and [errorCode] its code.
 */
public data class BroadcastResult(
    val errorCode: Int,
    val message: String,
    /** The node refused it for good and its inputs are spendable again. */
    val inputsReleased: Boolean = false,
    val status: BroadcastStatus = verdictStatus(errorCode),
    /** The node refused it because spends from Sapling are paused; a queued send is still resent. */
    val saplingFrozen: Boolean = false,
) {
    /** The payment is on its way: accepted, or kept and resent by the wallet. */
    public val accepted: Boolean get() = status != BroadcastStatus.REJECTED
}

public enum class BroadcastStatus {
    ACCEPTED,

    /** Not accepted yet, but kept: the wallet resends it until it is mined or proven never mined. */
    QUEUED,
    REJECTED,
}

internal fun verdictStatus(errorCode: Int): BroadcastStatus =
    if (errorCode == 0) BroadcastStatus.ACCEPTED else BroadcastStatus.REJECTED

/**
 * Who a send pays and the total they receive as signed (after a recipient-paid fee). With it the
 * wallet keeps the send and resends it until it is mined or proven never mined.
 */
public data class SendSummary(
    val recipients: List<String>,
    val amount: Long,
) {
    init {
        require(recipients.isNotEmpty()) { "A send summary needs a recipient" }
        require(recipients.none(String::isBlank)) { "Recipients must not be blank" }
        require(amount >= 0) { "Amount must not be negative: $amount" }
    }
}

/**
 * What sending the whole balance delivers. To send it, prepare [amount] + [fee] with the options of
 * the quote changed to `options.copy(sourcePools = max.sourcePools ?: options.sourcePools,
 * recipientPaysFee = true, smartTransparent = false)`: a plain plan for [amount] may leave a note
 * behind.
 */
public data class MaxSendable(
    val amount: Long,
    val fee: Long,
    /** The relay size limit, not the balance, bounds [amount]: the rest needs another transaction. */
    val limitedBySize: Boolean,
    /**
     * The pools to prepare with when Max had to choose: from NU8 on one transaction does not spend
     * Sapling and another pool. It is what the payment may spend from, not a list of the pools it
     * spends. `null` when there was no choice or nothing can be delivered.
     */
    val sourcePools: PoolSet? = null,
)

/**
 * One observation of the mempool. The flow ends when the native run stops — cleanly on
 * cancellation, with a [ZcashException] when reading failed.
 */
public sealed interface MempoolEvent {

    /**
     * A new observation epoch opened at [height]. It is NOT a claim that anything was mined:
     * the height is read before the stream reopens, so a transaction seen in the previous
     * epoch may still be unmined and still in the mempool.
     */
    public data class Epoch(val height: Int) : MempoolEvent

    /** A transaction sitting in the mempool that decrypted for at least one local account. */
    public data class Unconfirmed(
        val txid: String,
        val amounts: List<MempoolAmount>,
        val notes: List<MempoolNote>,
        val size: Int,
    ) : MempoolEvent
}

/** The net value an unconfirmed transaction moves for one account, in zatoshi. */
public data class MempoolAmount(
    val account: Int,
    val value: Long,
)

/** [memo] belongs to this note only — on a spend that is the memo of someone else's output. */
public data class MempoolNote(
    val account: Int,
    val value: Long,
    val pool: Pool,
    val memo: String?,
)

/**
 * Process-wide diagnostics of the SDK's native database opens. [cantOpenFailures] and
 * [recoveredByRetry] count acquire attempts; [nativeCantOpen] counts SQLite's own reports (one
 * failure can emit two), so compare it by growth. [recent] is SQLite's log, paths and SQL removed.
 */
public data class DatabaseStats(
    public val opens: Long,
    public val nativeCantOpen: Long,
    public val cantOpenFailures: Long,
    public val recoveredByRetry: Long,
    public val lastError: String?,
    public val recent: List<String>,
    public val pools: List<DatabasePool> = emptyList(),
    public val lastSeq: Long = 0,
)

/** One connection pool's current footprint, as the native side samples it. */
public data class DatabasePool(
    public val id: Long,
    public val path: String,
    public val size: Int,
    public val idle: Int,
)

@Serializable
internal data class DatabaseStatsDto(
    val opens: Long,
    val nativeCantopen: Long,
    val cantopenFailures: Long,
    val recoveredByRetry: Long,
    val lastError: String? = null,
    val recent: List<String> = emptyList(),
    val lastSeq: Long = 0,
    val pools: List<DatabasePoolDto> = emptyList(),
) {
    fun toDatabaseStats(): DatabaseStats =
        DatabaseStats(
            opens,
            nativeCantopen,
            cantopenFailures,
            recoveredByRetry,
            lastError,
            recent,
            pools.map { it.toDatabasePool() },
            lastSeq,
        )
}

@Serializable
internal data class DatabasePoolDto(
    val id: Long,
    val path: String,
    val size: Int,
    val idle: Int,
) {
    fun toDatabasePool(): DatabasePool = DatabasePool(id, path, size, idle)
}

internal fun parseDatabaseStats(json: String): DatabaseStats =
    nativeJson.decodeFromString<DatabaseStatsDto>(json).toDatabaseStats()

/**
 * Process-wide: [streamBreaks] counts every failure of a sync's compact-block stream, a failed
 * reopen included; [streamResumed] counts reopens that then delivered a block.
 */
public data class NetworkStats(
    public val streamBreaks: Long,
    public val streamResumed: Long,
)

@Serializable
internal data class NetworkStatsDto(
    val streamBreaks: Long,
    val streamResumed: Long,
) {
    fun toNetworkStats(): NetworkStats = NetworkStats(streamBreaks, streamResumed)
}

internal fun parseNetworkStats(json: String): NetworkStats =
    nativeJson.decodeFromString<NetworkStatsDto>(json).toNetworkStats()

/**
 * One measurement of a mainnet lightwalletd server. [infoMs] covers a fresh connect plus
 * `GetLightdInfo`; [rangeMs] the block range that ends at [blockHeight].
 */
public data class ServerProbe(
    public val chainName: String,
    public val saplingActivationHeight: Int,
    public val consensusBranchId: String,
    public val blockHeight: Int,
    public val estimatedHeight: Int,
    /** The server's branch id is the one mainnet has at [blockHeight]. */
    public val branchIdMatches: Boolean,
    public val infoMs: Long,
    public val rangeMs: Long,
    public val rangeBlocksReceived: Int,
    /**
     * What `GetLatestBlock` answered on the same connection. A lagging backend behind a balancer
     * can report it far below [blockHeight].
     */
    public val latestHeight: Int,
)

@Serializable
internal data class ServerProbeDto(
    val chainName: String,
    val saplingActivationHeight: Int,
    val consensusBranchId: String,
    val blockHeight: Int,
    val estimatedHeight: Int,
    val branchIdMatches: Boolean,
    val infoMs: Long,
    val rangeMs: Long,
    val rangeBlocksReceived: Int,
    val latestHeight: Int,
) {
    fun toServerProbe(): ServerProbe = ServerProbe(
        chainName = chainName,
        saplingActivationHeight = saplingActivationHeight,
        consensusBranchId = consensusBranchId,
        blockHeight = blockHeight,
        estimatedHeight = estimatedHeight,
        branchIdMatches = branchIdMatches,
        infoMs = infoMs,
        rangeMs = rangeMs,
        rangeBlocksReceived = rangeBlocksReceived,
        latestHeight = latestHeight,
    )
}

internal fun parseServerProbe(json: String): ServerProbe =
    nativeJson.decodeFromString<ServerProbeDto>(json).toServerProbe()
