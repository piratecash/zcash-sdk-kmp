package cash.p.zcash

/**
 * The single JNI binding. Android and desktop are both JVM targets, so neither a C ABI
 * nor a second wrapper is needed.
 *
 * A wallet is addressed by the opaque handle [open] returns; `0` is never a valid handle.
 * Every function throws on native failure, so nothing here reports errors in-band.
 */
internal object ZcashJni {

    external fun initDataDir(directory: String)

    /** Process-wide database open counters and SQLite's recent log, as JSON. Needs no wallet. */
    external fun databaseStats(): String

    /** Process-wide compact-block stream counters, as JSON. Needs no wallet. */
    external fun networkStats(): String

    /** The largest serialized transaction a node relays. Needs no wallet. */
    external fun maxRelayTxSize(): Int

    external fun probeServer(
        url: String,
        transport: Byte,
        proxy: String,
        rangeBlocks: Int,
        timeoutMs: Long,
    ): String

    external fun open(
        dbPath: String,
        dbKey: ByteArray?,
        coin: Byte,
        url: String,
        serverType: Byte,
        transport: Byte,
        proxy: String,
        privateLookupMode: Byte,
        privateLookupUrl: String,
    ): Long

    external fun close(handle: Long)

    external fun releaseDatabase(dbPath: String, timeoutMs: Long): Boolean

    external fun newAccount(
        handle: Long,
        name: String,
        key: String,
        passphrase: String?,
        birthHeight: Int,
        pools: Int,
        accountIndex: Int,
    ): Int

    external fun listAccounts(handle: Long): String

    external fun deleteAccount(handle: Long, account: Int)

    external fun setAccount(handle: Long, account: Int)

    external fun setServer(handle: Long, url: String, serverType: Byte, transport: Byte, proxy: String)

    external fun setPrivateLookup(handle: Long, mode: Byte, url: String)

    /** The setting a public lookup would be agreed to under; 0 when there is nothing to agree to. */
    external fun publicLookupConsent(handle: Long): Long

    external fun isPrivateLookupUrl(url: String): Boolean

    external fun fetchDetailsPublicly(handle: Long, account: Int, txid: String)

    external fun postQuantumHistoryAvailable(handle: Long): Boolean

    external fun accountAddresses(handle: Long, account: Int): String

    external fun balance(handle: Long, account: Int, confirmations: Int): LongArray

    external fun accountUfvk(handle: Long, account: Int): String

    /** A fresh receive-scope transparent address, or `null` when the account has no transparent key. */
    external fun nextTransparentAddress(handle: Long, account: Int): String?

    /**
     * The lowest receive-scope address above [minIndexExclusive] (none when negative) that is neither
     * used nor in [excluded], as `"{address}\n{certified}\n{gap}"`; `null` when the account has no
     * transparent key. [excluded] crosses newline-joined.
     */
    external fun nextUnusedTransparentAddress(
        handle: Long,
        account: Int,
        excluded: String,
        minIndexExclusive: Int,
    ): String?

    /** Highest receive-scope index stored for the account; -1 when none is. */
    external fun highestStoredTransparentAddressIndex(handle: Long, account: Int): Int

    /** Highest receive-scope index of the account with history in the database; -1 when none has any. */
    external fun highestUsedTransparentAddressIndex(handle: Long, account: Int): Int

    /** Stores every receive-scope address above the highest stored one through [index]; returns how many. */
    external fun reserveTransparentAddressesThrough(handle: Long, account: Int, index: Int): Int

    /** How far the account's transparent space has been swept, as `"{certified}\n{gap}\n{trim}"`. */
    external fun transparentCoverage(handle: Long, account: Int): String

    /** Unspent value at [address] in zatoshi, as of the last sync. */
    external fun transparentBalance(handle: Long, account: Int, address: String): Long

    /** Receive-scope derivation index of [address] among the account's own addresses; -1 when it is not one. */
    external fun transparentAddressIndex(handle: Long, account: Int, address: String): Int

    /** Re-derives transparent addresses the account used before a restore. Returns how many were added. */
    external fun discoverTransparentAddresses(
        handle: Long,
        account: Int,
        endHeight: Int,
        gapLimit: Int,
        concurrency: Int,
        publicLookup: Long,
    ): Int

    /** Probes every index in `[fromIndex, toIndex)` of both scopes. Returns how many stored there have history. */
    external fun discoverTransparentAddressRange(
        handle: Long,
        account: Int,
        endHeight: Int,
        fromIndex: Int,
        toIndex: Int,
        concurrency: Int,
        publicLookup: Long,
    ): Int

    /** Conservative lower bound on what is spendable using only the pools in [poolMask], in zatoshi. */
    external fun maxSpendable(handle: Long, account: Int, confirmations: Int, poolMask: Int): Long

    external fun listTransactions(handle: Long, account: Int): String

    external fun synchronize(
        handle: Long,
        accounts: IntArray,
        currentHeight: Int,
        actionsPerSync: Int,
        transparentLimit: Int,
        checkpointAge: Int,
        noskipDetails: Boolean,
        maxStreams: Int,
        bufferMegabytes: Int,
        publicLookup: Long,
    ): Int

    external fun cancelSync()

    /** Packed `(height, time)` of the last reported block; `0` before the first one. */
    external fun syncProgress(): Long

    external fun latestHeight(handle: Long): Int

    /** A read-only extra source for Sapling params, e.g. an existing ECC SDK install. */
    external fun setLegacyParamsDir(directory: String)

    external fun prepare(
        handle: Long,
        account: Int,
        recipientsJson: String,
        srcPools: Byte,
        recipientPaysFee: Boolean,
        smartTransparent: Boolean,
        confirmations: Int,
        hardwareSigning: Boolean,
        externalPcztSigning: Boolean,
    ): ByteArray

    external fun maxSendable(
        handle: Long,
        account: Int,
        recipientJson: String,
        srcPools: Byte,
        confirmations: Int,
        hardwareSigning: Boolean,
        externalPcztSigning: Boolean,
    ): String

    external fun feePerAction(handle: Long, targetHeight: Int): Long

    external fun transactionPlan(handle: Long, pkg: ByteArray): String

    /** Stateless: needs no open wallet. The JSON payload an external signer (e.g. Trezor) reviews and signs. */
    external fun transparentSigningRequest(coin: Byte, pkg: ByteArray): String

    /** Stateless: needs no open wallet. Applies device-produced signatures and finalizes the transparent bundle. */
    external fun applyTransparentSignatures(
        pkg: ByteArray,
        indices: IntArray,
        sigs: Array<ByteArray>,
    ): ByteArray

    /** Stateless: adds the proofs to a package an external device will sign. */
    external fun proveTransaction(pkg: ByteArray): ByteArray

    /** Stateless: the JSON field view an external device signs from. */
    external fun externalSigningView(coin: Byte, pkg: ByteArray, accountIndex: Int): String

    /** Stateless: applies an external device's signatures and finalizes the spends. */
    external fun applyExternalSignatures(
        pkg: ByteArray,
        orchardIndices: IntArray,
        orchardSigs: Array<ByteArray>,
        ironwoodIndices: IntArray,
        ironwoodSigs: Array<ByteArray>,
        transparentIndices: IntArray,
        transparentSigs: Array<ByteArray>,
    ): ByteArray

    external fun signTransaction(
        handle: Long,
        account: Int,
        pkg: ByteArray,
        spendingKey: ByteArray,
        pqSeed: ByteArray?,
    ): ByteArray

    /** Null when the account has no seed or the network no NU8. */
    external fun registerPostQuantumKey(handle: Long, account: Int, seed: ByteArray): String?

    /** Stateless: needs no open wallet. */
    external fun deriveSpendingKey(
        coin: Byte,
        phrase: String,
        passphrase: String?,
        accountIndex: Int,
    ): ByteArray

    /** Stateless: needs no open wallet. */
    external fun deriveSeed(phrase: String, passphrase: String?): ByteArray

    /** Stateless: needs no open wallet. */
    external fun deriveTransparentAccountKey(
        coin: Byte,
        phrase: String,
        passphrase: String?,
    ): String

    /** Stateless: needs no open wallet. */
    external fun deriveUfvk(
        coin: Byte,
        phrase: String,
        passphrase: String?,
    ): String

    /** Stateless: needs no open wallet. */
    external fun deriveSaplingViewingKey(coin: Byte, key: String): String?

    /** Stateless: needs no open wallet. */
    external fun generateSeedPhrase(): String

    /** Stateless: needs no open wallet. */
    external fun deriveAddresses(
        coin: Byte,
        phrase: String,
        passphrase: String?,
        accountIndex: Int,
    ): String

    /** Stateless: needs no open wallet. */
    external fun addressesFromViewingKey(coin: Byte, viewingKey: String): String

    /** Stateless: needs no open wallet. Returns `"invalid"` rather than throwing. */
    external fun addressKind(coin: Byte, address: String): String

    /** Stateless: needs no open wallet. Which receiver kinds [address] carries. */
    external fun addressReceivers(coin: Byte, address: String): String

    /** Stateless: needs no open wallet. The Orchard receiver of a unified [address] alone; `null` otherwise. */
    external fun orchardOnlyAddress(coin: Byte, address: String): String?

    /** Stateless: needs no open wallet. The Sapling receiver of a unified [address] alone; `null` otherwise. */
    external fun saplingOnlyAddress(coin: Byte, address: String): String?

    /** Stateless: needs no open wallet. The `t1…` address a TEX [address] encodes; `null` otherwise. */
    external fun transparentAddressOfTex(coin: Byte, address: String): String?

    /** Stateless: needs no open wallet. Whether ZIP 219 has closed Sapling pool deposits at [height]. */
    external fun isSaplingClosed(height: Int, coin: Byte): Boolean

    /** Stateless: needs no open wallet. The component mask `key` encodes, not spendable pools. */
    external fun keyPools(coin: Byte, key: String): Int

    /** Stateless: needs no open wallet and no account, unlike [addressesFromViewingKey]. */
    external fun addressesFromKey(coin: Byte, key: String): String

    /** Stateless: needs no open wallet. Whether `newAccount` would import [key] as a spending key. */
    external fun isSpendingKey(coin: Byte, key: String): Boolean

    /** Stateless: needs no open wallet. The signing envelope for a standalone spending [key]. */
    external fun importSpendingKey(coin: Byte, key: String): ByteArray

    external fun extractTransaction(pkg: ByteArray): ByteArray

    /** Stateless: needs no open wallet. */
    external fun transactionId(tx: ByteArray): String

    external fun reserveForBroadcast(
        handle: Long,
        account: Int,
        tx: ByteArray,
        requireOwnInputs: Boolean,
    )

    external fun rememberSentAddresses(handle: Long, account: Int, tx: ByteArray, addressesJson: String)

    /** Returns the txid. [summaryJson] `null` reserves without keeping the send for delivery. */
    external fun reservePackageForBroadcast(handle: Long, account: Int, pkg: ByteArray, summaryJson: String?): String

    external fun broadcastPackage(
        handle: Long,
        account: Int,
        height: Int,
        pkg: ByteArray,
        summaryJson: String?,
    ): String

    external fun broadcastTransaction(
        handle: Long,
        account: Int,
        height: Int,
        tx: ByteArray,
        requireOwnInputs: Boolean,
    ): String

    external fun migrationStatus(handle: Long, account: Int): String

    external fun migrationStep(handle: Long, account: Int, spendingKey: ByteArray): String

    /** Starts the process-wide mempool subscription; it writes nothing to the database. */
    external fun mempoolStart(handle: Long)

    /** The next event as JSON, or `null` when none arrived within [timeoutMs]. */
    external fun mempoolNext(timeoutMs: Long): String?

    /** Returns only once the native reader has actually stopped. */
    external fun mempoolStop()
}
