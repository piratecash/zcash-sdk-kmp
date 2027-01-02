package cash.p.zcash

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** One instance, tolerant by design: a field added on the Rust side must not break this build. */
internal val nativeJson: Json = Json { ignoreUnknownKeys = true }

@Serializable
internal data class AccountDto(
    val id: Int,
    val name: String,
    val birth: Int,
    val aindex: Int,
    val dindex: Int,
    val position: Int,
    val hidden: Boolean,
    val enabled: Boolean,
    @SerialName("internal") val isInternal: Boolean,
    val hw: Int,
    val height: Int,
    val time: Long,
    val balance: Long,
) {
    fun toAccountInfo(): AccountInfo = AccountInfo(
        id = id,
        name = name,
        birthHeight = birth,
        accountIndex = aindex,
        diversifierIndex = dindex,
        position = position,
        height = height,
        time = time,
        balance = balance,
        hidden = hidden,
        enabled = enabled,
        internal = isInternal,
        hardwareWallet = hw != 0,
    )
}

@Serializable
internal data class AddressesDto(
    val unified: String? = null,
    val sapling: String? = null,
    val orchard: String? = null,
    val transparent: String? = null,
    val diversifierIndex: Int,
    val postQuantum: String? = null,
) {
    fun toAddresses(): Addresses =
        Addresses(unified, sapling, orchard, transparent, diversifierIndex, postQuantum)
}

@Serializable
internal data class RecipientDto(
    val address: String,
    val amount: Long,
    val pools: Int? = null,
    val memo: String? = null,
    val opReturn: String? = null,
)

/** ZSA fields are not exposed to Kotlin yet; rlz fills them from `Recipient::default()`. */
private fun Recipient.toDto(): RecipientDto = RecipientDto(
    address = address,
    amount = amount,
    pools = pools?.mask,
    memo = memo,
    opReturn = opReturn,
)

@Serializable
internal data class TxPlanInDto(
    val pool: Int,
    val amount: Long?,
    val assetName: String,
) {
    fun toPlanInput(): PlanInput = PlanInput(pool.toPool(), amount, assetName)
}

@Serializable
internal data class TxPlanOutDto(
    val pool: Int,
    val amount: Long,
    val address: String,
    val assetName: String,
) {
    fun toPlanOutput(): PlanOutput = PlanOutput(pool.toPool(), amount, address, assetName)
}

@Serializable
internal data class TxPlanDto(
    val height: Int,
    val inputs: List<TxPlanInDto>,
    val outputs: List<TxPlanOutDto>,
    val fee: Long,
    val canSign: Boolean,
    val canBroadcast: Boolean,
    val steps: Int = 1,
    val opReturn: String? = null,
) {
    fun toTransactionPlan(): TransactionPlan = TransactionPlan(
        height = height,
        inputs = inputs.map(TxPlanInDto::toPlanInput),
        outputs = outputs.map(TxPlanOutDto::toPlanOutput),
        fee = fee,
        canSign = canSign,
        canBroadcast = canBroadcast,
        steps = steps,
        opReturn = opReturn,
    )
}

@Serializable
internal data class TransactionDto(
    val id: Int,
    val txid: String,
    val height: Int,
    val time: Long,
    val value: Long,
    val memo: String? = null,
    val fee: Long = 0,
    val totalReceived: Long = 0,
    val isChange: Boolean = false,
    val recipient: String? = null,
    val poolValues: List<PoolValueDto> = emptyList(),
    val failed: Boolean = false,
    val missingDetails: String? = null,
) {
    fun toTransaction(): Transaction = Transaction(
        id = id,
        txid = txid,
        height = height,
        time = time,
        value = value,
        memo = memo,
        fee = fee,
        totalReceived = totalReceived,
        isChange = isChange,
        recipient = recipient,
        // A pool this SDK version does not know must not hide the rest of the history.
        poolValues = poolValues.mapNotNull { dto -> dto.pool.toPoolOrNull()?.to(dto.value) }.toMap(),
        failed = failed,
        missingDetails = MissingDetails.entries.firstOrNull { it.code == missingDetails },
    )
}

@Serializable
internal data class PoolValueDto(val pool: Int, val value: Long)

internal fun parseAccounts(json: String): List<AccountInfo> =
    nativeJson.decodeFromString<List<AccountDto>>(json).map(AccountDto::toAccountInfo)

internal fun parseTransactions(json: String): List<Transaction> =
    nativeJson.decodeFromString<List<TransactionDto>>(json).map(TransactionDto::toTransaction)

internal fun parseAddresses(json: String): Addresses =
    nativeJson.decodeFromString<AddressesDto>(json).toAddresses()

internal fun encodeRecipients(recipients: List<Recipient>): String =
    nativeJson.encodeToString(recipients.map(Recipient::toDto))

internal fun encodeAddresses(addresses: List<String>): String = nativeJson.encodeToString(addresses)

internal fun parseTransactionPlan(json: String): TransactionPlan =
    nativeJson.decodeFromString<TxPlanDto>(json).toTransactionPlan()

/**
 * Bridges rlz's `transparent_signing_request` wire JSON, which — unlike every other DTO
 * here — is plain snake_case: it is serialized straight from the Rust struct, with no
 * camelCase Rust-side DTO layer in between.
 */
@Serializable
internal data class TransparentSigningRequestDto(
    @SerialName("tx_version") val txVersion: Int,
    @SerialName("version_group_id") val versionGroupId: Long,
    @SerialName("consensus_branch_id") val consensusBranchId: Long,
    @SerialName("expiry_height") val expiryHeight: Int,
    @SerialName("lock_time") val lockTime: Long,
    val shielded: ShieldedCountsDto,
    val inputs: List<TransparentSigningInputDto>,
    val outputs: List<TransparentSigningOutputDto>,
) {
    fun toTransparentSigningRequest(): TransparentSigningRequest = TransparentSigningRequest(
        txVersion = txVersion,
        versionGroupId = versionGroupId,
        consensusBranchId = consensusBranchId,
        expiryHeight = expiryHeight,
        lockTime = lockTime,
        shielded = shielded.toShieldedCounts(),
        inputs = inputs.map(TransparentSigningInputDto::toTransparentSigningInput),
        outputs = outputs.map(TransparentSigningOutputDto::toTransparentSigningOutput),
    )
}

@Serializable
internal data class ShieldedCountsDto(
    @SerialName("sapling_spends") val saplingSpends: Int,
    @SerialName("sapling_outputs") val saplingOutputs: Int,
    @SerialName("orchard_actions") val orchardActions: Int,
) {
    fun toShieldedCounts(): ShieldedCounts = ShieldedCounts(saplingSpends, saplingOutputs, orchardActions)
}

@Serializable
internal data class TransparentSigningInputDto(
    val index: Int,
    @SerialName("prev_txid") val prevTxid: String,
    @SerialName("prev_index") val prevIndex: Int,
    val value: Long,
    val sequence: Long,
    val scope: Int,
    val dindex: Int,
    @SerialName("script_pubkey") val scriptPubkey: String,
) {
    fun toTransparentSigningInput(): TransparentSigningInput = TransparentSigningInput(
        index = index,
        prevTxid = prevTxid,
        prevIndex = prevIndex,
        value = value,
        sequence = sequence,
        scope = scope,
        dindex = dindex,
        scriptPubkey = scriptPubkey,
    )
}

@Serializable
internal data class TransparentSigningOutputDto(
    val index: Int,
    val value: Long,
    val address: String,
    @SerialName("is_change") val isChange: Boolean,
    val scope: Int? = null,
    val dindex: Int? = null,
) {
    fun toTransparentSigningOutput(): TransparentSigningOutput = TransparentSigningOutput(
        index = index,
        value = value,
        address = address,
        isChange = isChange,
        scope = scope,
        dindex = dindex,
    )
}

internal fun parseTransparentSigningRequest(json: String): TransparentSigningRequest =
    nativeJson.decodeFromString<TransparentSigningRequestDto>(json).toTransparentSigningRequest()

/** Bridges rlz's `ExternalSigningView`, plain snake_case like [TransparentSigningRequestDto]. */
@Serializable
internal data class ExternalSigningViewDto(
    @SerialName("tx_version") val txVersion: Int,
    @SerialName("version_group_id") val versionGroupId: Long,
    @SerialName("consensus_branch_id") val consensusBranchId: Long,
    @SerialName("fallback_lock_time") val fallbackLockTime: Long? = null,
    @SerialName("expiry_height") val expiryHeight: Int,
    @SerialName("coin_type") val coinType: Int,
    @SerialName("tx_modifiable") val txModifiable: Int,
    @SerialName("transparent_inputs") val transparentInputs: List<ExternalTransparentInputDto>,
    @SerialName("transparent_outputs") val transparentOutputs: List<ExternalTransparentOutputDto>,
    val orchard: ExternalActionBundleDto? = null,
    val ironwood: ExternalActionBundleDto? = null,
) {
    fun toExternalSigningView(): ExternalSigningView = ExternalSigningView(
        txVersion = txVersion,
        versionGroupId = versionGroupId,
        consensusBranchId = consensusBranchId,
        fallbackLockTime = fallbackLockTime,
        expiryHeight = expiryHeight,
        coinType = coinType,
        txModifiable = txModifiable,
        transparentInputs = transparentInputs.map(ExternalTransparentInputDto::toModel),
        transparentOutputs = transparentOutputs.map(ExternalTransparentOutputDto::toModel),
        orchard = orchard?.toModel(),
        ironwood = ironwood?.toModel(),
    )
}

@Serializable
internal data class ExternalKeyDerivationDto(
    val pubkey: String,
    @SerialName("seed_fingerprint") val seedFingerprint: String,
    val path: List<Long>,
) {
    fun toModel(): ExternalKeyDerivation = ExternalKeyDerivation(pubkey, seedFingerprint, path)
}

@Serializable
internal data class ExternalTransparentInputDto(
    @SerialName("prevout_txid") val prevoutTxid: String,
    @SerialName("prevout_index") val prevoutIndex: Int,
    val sequence: Long? = null,
    val value: Long,
    @SerialName("script_pubkey") val scriptPubkey: String,
    @SerialName("sighash_type") val sighashType: Int,
    val derivation: ExternalKeyDerivationDto,
) {
    fun toModel(): ExternalTransparentInput = ExternalTransparentInput(
        prevoutTxid = prevoutTxid,
        prevoutIndex = prevoutIndex,
        sequence = sequence,
        value = value,
        scriptPubkey = scriptPubkey,
        sighashType = sighashType,
        derivation = derivation.toModel(),
    )
}

@Serializable
internal data class ExternalTransparentOutputDto(
    val value: Long,
    @SerialName("script_pubkey") val scriptPubkey: String,
    val derivation: ExternalKeyDerivationDto? = null,
) {
    fun toModel(): ExternalTransparentOutput = ExternalTransparentOutput(value, scriptPubkey, derivation?.toModel())
}

@Serializable
internal data class ExternalActionBundleDto(
    val actions: List<ExternalActionDto>,
    val flags: Int,
    @SerialName("value_balance") val valueBalance: Long,
    val anchor: String,
    @SerialName("note_plaintext_version") val notePlaintextVersion: Int,
    @SerialName("sign_indices") val signIndices: List<Int>,
) {
    fun toModel(): ExternalActionBundle = ExternalActionBundle(
        actions = actions.map(ExternalActionDto::toModel),
        flags = flags,
        valueBalance = valueBalance,
        anchor = anchor,
        notePlaintextVersion = notePlaintextVersion,
        signIndices = signIndices,
    )
}

@Serializable
internal data class ExternalActionDto(
    @SerialName("cv_net") val cvNet: String,
    val nullifier: String,
    val rk: String,
    @SerialName("spend_recipient") val spendRecipient: String,
    @SerialName("spend_value") val spendValue: Long,
    @SerialName("spend_rho") val spendRho: String,
    @SerialName("spend_rseed") val spendRseed: String,
    val alpha: String,
    @SerialName("seed_fingerprint") val seedFingerprint: String,
    val path: List<Long>,
    val cmx: String,
    @SerialName("ephemeral_key") val ephemeralKey: String,
    @SerialName("enc_ciphertext") val encCiphertext: String,
    @SerialName("out_ciphertext") val outCiphertext: String,
    val recipient: String,
    @SerialName("recipient_address") val recipientAddress: String,
    val value: Long,
    val rseed: String,
    val rcv: String,
) {
    fun toModel(): ExternalAction = ExternalAction(
        cvNet = cvNet,
        nullifier = nullifier,
        rk = rk,
        spendRecipient = spendRecipient,
        spendValue = spendValue,
        spendRho = spendRho,
        spendRseed = spendRseed,
        alpha = alpha,
        seedFingerprint = seedFingerprint,
        path = path,
        cmx = cmx,
        ephemeralKey = ephemeralKey,
        encCiphertext = encCiphertext,
        outCiphertext = outCiphertext,
        recipient = recipient,
        recipientAddress = recipientAddress,
        value = value,
        rseed = rseed,
        rcv = rcv,
    )
}

internal fun parseExternalSigningView(json: String): ExternalSigningView =
    nativeJson.decodeFromString<ExternalSigningViewDto>(json).toExternalSigningView()

/**
 * The native layer returns available, locked, change, value per pool in [Pool] bit order, then
 * the count of transparent linkability groups.
 */
internal fun LongArray.toPoolBalance(): PoolBalance =
    PoolBalance(
        Pool.entries.associateWith { pool ->
            val base = pool.bit * BALANCE_FIELDS
            Balance(
                available = getOrElse(base) { 0L },
                locked = getOrElse(base + 1) { 0L },
                changePending = getOrElse(base + 2) { 0L },
                valuePending = getOrElse(base + 3) { 0L },
                transparentGroups = if (pool == Pool.TRANSPARENT) {
                    getOrElse(Pool.entries.size * BALANCE_FIELDS) { 0L }.toInt()
                } else {
                    0
                },
            )
        }
    )

private const val BALANCE_FIELDS = 4

/** [Pool.bit] is the wire index for a single pool (distinct from [PoolSet]'s bitmask). */
private fun Int.toPool(): Pool = checkNotNull(toPoolOrNull()) { "Unknown pool bit: $this" }

private fun Int.toPoolOrNull(): Pool? = Pool.entries.firstOrNull { it.bit == this }

@Serializable
internal data class MigrationStatusDto(
    val phase: String,
    val sdNotesCount: Int,
    val nonSdNotesCount: Int,
    val ironwoodSdCount: Int,
) {
    fun toMigrationStatus(): MigrationStatus = MigrationStatus(
        phase = phase.toMigrationPhase(),
        standardNotes = sdNotesCount,
        nonStandardNotes = nonSdNotesCount,
        migratedNotes = ironwoodSdCount,
    )
}

@Serializable
internal data class MigrationStepDto(
    val event: String,
    val fee: Long,
    val txid: String? = null,
    val status: MigrationStatusDto,
) {
    fun toMigrationStep(): MigrationStep = MigrationStep(
        event = event.toMigrationEvent(),
        fee = fee,
        txid = txid,
        status = status.toMigrationStatus(),
    )
}

internal fun parseAddressKind(wire: String): ZcashAddressKind? = when (wire) {
    "transparent" -> ZcashAddressKind.TRANSPARENT
    "sapling" -> ZcashAddressKind.SAPLING
    "unified" -> ZcashAddressKind.UNIFIED
    "tex" -> ZcashAddressKind.TEX
    "post_quantum" -> ZcashAddressKind.POST_QUANTUM
    "invalid" -> null
    else -> throw ZcashException("Unknown address kind: $wire")
}

/** Bridges `address_receivers`'s plain snake_case wire JSON — see [TransparentSigningRequestDto]. */
@Serializable
internal data class AddressReceiversDto(
    @SerialName("has_transparent") val hasTransparent: Boolean,
    @SerialName("has_sapling") val hasSapling: Boolean = false,
    @SerialName("has_orchard") val hasOrchard: Boolean = false,
)

internal fun parseAddressReceivers(json: String): AddressReceivers =
    nativeJson.decodeFromString<AddressReceiversDto>(json).let {
        AddressReceivers(
            hasTransparent = it.hasTransparent,
            hasSapling = it.hasSapling,
            hasOrchard = it.hasOrchard,
        )
    }

private fun String.toMigrationPhase(): MigrationPhase = when (this) {
    "splitting" -> MigrationPhase.SPLITTING
    "migrating" -> MigrationPhase.MIGRATING
    "complete" -> MigrationPhase.COMPLETE
    else -> throw ZcashException("Unknown migration phase: $this")
}

private fun String.toMigrationEvent(): MigrationEvent = when (this) {
    "splitComplete" -> MigrationEvent.SPLIT_COMPLETE
    "migrateComplete" -> MigrationEvent.MIGRATE_COMPLETE
    "complete" -> MigrationEvent.COMPLETE
    "nothingToDo" -> MigrationEvent.NOTHING_TO_DO
    else -> throw ZcashException("Unknown migration event: $this")
}

internal fun parseMigrationStatus(json: String): MigrationStatus =
    nativeJson.decodeFromString<MigrationStatusDto>(json).toMigrationStatus()

internal fun parseMigrationStep(json: String): MigrationStep =
    nativeJson.decodeFromString<MigrationStepDto>(json).toMigrationStep()

@Serializable
internal data class BroadcastResultDto(
    val errorCode: Int,
    val message: String,
    val inputsReleased: Boolean = false,
    val status: String? = null,
    val saplingFrozen: Boolean = false,
)

internal fun parseBroadcastResult(json: String): BroadcastResult =
    nativeJson.decodeFromString<BroadcastResultDto>(json).let {
        BroadcastResult(
            errorCode = it.errorCode,
            message = it.message,
            inputsReleased = it.inputsReleased,
            status = it.status?.toBroadcastStatus() ?: verdictStatus(it.errorCode),
            saplingFrozen = it.saplingFrozen,
        )
    }

private fun String.toBroadcastStatus(): BroadcastStatus = when (this) {
    "accepted" -> BroadcastStatus.ACCEPTED
    "queued" -> BroadcastStatus.QUEUED
    "rejected" -> BroadcastStatus.REJECTED
    else -> throw ZcashException("Unknown broadcast status: $this")
}

@Serializable
internal data class SendSummaryDto(
    val recipients: List<String>,
    val amount: Long,
)

internal fun encodeSendSummary(summary: SendSummary?): String? =
    summary?.let { nativeJson.encodeToString(SendSummaryDto(it.recipients, it.amount)) }

@Serializable
internal data class MaxSendableDto(
    val amount: Long,
    val fee: Long,
    val limitedBySize: Boolean,
    val sourcePools: Int? = null,
)

internal fun parseMaxSendable(json: String): MaxSendable =
    nativeJson.decodeFromString<MaxSendableDto>(json).let {
        MaxSendable(
            amount = it.amount,
            fee = it.fee,
            limitedBySize = it.limitedBySize,
            sourcePools = it.sourcePools?.let(::PoolSet),
        )
    }

@Serializable
internal data class MempoolAmountDto(
    val account: Int,
    val value: Long,
) {
    fun toMempoolAmount(): MempoolAmount = MempoolAmount(account, value)
}

@Serializable
internal data class MempoolNoteDto(
    val account: Int,
    val value: Long,
    val pool: Int,
    val memo: String? = null,
) {
    fun toMempoolNote(): MempoolNote = MempoolNote(account, value, pool.toPool(), memo)
}

/** Flat on purpose: `kind` is read as an ordinary field, never as a polymorphic discriminator. */
@Serializable
internal data class MempoolEventDto(
    val kind: String,
    val height: Int = 0,
    val txid: String = "",
    val amounts: List<MempoolAmountDto> = emptyList(),
    val notes: List<MempoolNoteDto> = emptyList(),
    val size: Int = 0,
    val error: String? = null,
)

/** `null` means the run ended on its own; an end caused by a failure throws instead. */
internal fun parseMempoolEvent(json: String): MempoolEvent? =
    nativeJson.decodeFromString<MempoolEventDto>(json).toMempoolEvent()

private fun MempoolEventDto.toMempoolEvent(): MempoolEvent? = when (kind) {
    "epoch" -> MempoolEvent.Epoch(height)
    "unconfirmed" -> MempoolEvent.Unconfirmed(
        txid = txid,
        amounts = amounts.map(MempoolAmountDto::toMempoolAmount),
        notes = notes.map(MempoolNoteDto::toMempoolNote),
        size = size,
    )
    "ended" -> {
        if (error != null) throw ZcashException(error)
        null
    }
    else -> throw ZcashException("Unknown mempool event: $kind")
}
