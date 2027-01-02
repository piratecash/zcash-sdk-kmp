package cash.p.zcash

/** Every failure raised on the native side reaches the caller as this. */
public class ZcashException(
    message: String,
    cause: Throwable? = null,
    public val stage: SyncStage? = null,
) : Exception(message, cause) {
    /** A best-effort guess from the native message. Order matters: "connect timed out" is a timeout. */
    public val category: FailureCategory
        get() {
            // The search server is not the wallet's server: its failure says nothing about that one.
            if (PRIVATE_LOOKUP_MARKER.containsMatchIn(message.orEmpty())) return FailureCategory.OTHER
            // SQLite's appended log is diagnostics, not the failure: its wording must not reclassify it.
            val detail = message.orEmpty().substringBefore(SQLITE_LOG_MARKER).lowercase()
            fun mentions(vararg markers: String) = markers.any { it in detail }
            return when {
                mentions("tls", "handshake") -> FailureCategory.TLS
                mentions("timeout", "timed out", "deadline") -> FailureCategory.TIMEOUT
                mentions("eof", "connect", "network", "socket", "dns", "lookup", "resolve", "transport error") ->
                    FailureCategory.NETWORK
                mentions("sqlite", "database") -> FailureCategory.DATABASE
                else -> FailureCategory.OTHER
            }
        }

    /** Set when the native side refused a plan the external signing device cannot sign. */
    public val externalSigningRefusal: ExternalSigningRefusal?
        get() = refusalCode(EXTERNAL_SIGNING_MARKER)?.let { code ->
            ExternalSigningRefusal.entries.firstOrNull { it.code == code }
        }

    /** Set when the native side refused a payment to a TEX address. */
    public val texRefusal: TexRefusal?
        get() = refusalCode(TEX_MARKER)?.let { code -> TexRefusal.entries.firstOrNull { it.code == code } }

    /** Set when a private lookup failed. */
    public val privateLookupFailure: PrivateLookupFailure?
        get() = refusalCode(PRIVATE_LOOKUP_MARKER)?.let { code ->
            PrivateLookupFailure.entries.firstOrNull { it.code == code }
        }

    /**
     * Set when, from NU8 on, the payment needs a deposit into Sapling or a spend of Sapling together with
     * another pool, which ZIP 219 forbids. Funds split between the two take two payments.
     */
    public val saplingPoolClosed: Boolean
        get() = "[sapling-closed]" in message.orEmpty()

    /** Set when the payment has a memo and goes to a transparent or post-quantum receiver of a unified address. */
    public val memoNotAllowed: Boolean
        get() = "[memo-not-allowed]" in message.orEmpty()

    /** Set when a payment with [Recipient.opReturn] goes to anything but a P2PKH or TEX address. */
    public val opReturnNotAllowed: Boolean
        get() = "[op-return-not-allowed]" in message.orEmpty()

    /** Set when a hardware or external signer was asked to pay a post-quantum address. */
    public val postQuantumAddress: Boolean
        get() = "[post-quantum-address]" in message.orEmpty()

    /** Set when the seed passed for an account was not the one the account was made from. */
    public val seedMismatch: Boolean
        get() = "[seed-mismatch]" in message.orEmpty()

    /** Set when the transaction spends post-quantum coins and no seed of the account was passed. */
    public val postQuantumKeyRequired: Boolean
        get() = "[post-quantum-key-required]" in message.orEmpty()

    /** Set when the transaction would exceed [ZcashSdk.MAX_RELAY_TX_SIZE]: nothing was reserved or sent. */
    public val transactionTooLarge: Boolean
        get() = "[tx-too-large]" in message.orEmpty()

    /** Set when a post-quantum recipient's amount is below the ZIP 273 dust threshold. */
    public val dustOutput: Boolean
        get() = "[dust-output]" in message.orEmpty()

    /** Set when the post-quantum change would be below the ZIP 273 dust threshold. */
    public val dustChange: Boolean
        get() = "[dust-change]" in message.orEmpty()

    private fun refusalCode(marker: Regex): String? = marker.find(message.orEmpty())?.groupValues?.get(1)
}

private val EXTERNAL_SIGNING_MARKER = Regex("""\[external-signing:([a-z-]+)]""")

/** Only at the start: elsewhere in the text it could be the word of a server that wants to be asked in public. */
private val PRIVATE_LOOKUP_MARKER = Regex("""^\[private-lookup:([a-z-]+)]""")
private val TEX_MARKER = Regex("""\[tex:([a-z-]+)]""")

/** Starts the tail the native side appends to a database error. */
private const val SQLITE_LOG_MARKER = " [sqlite: "

/** The step of a sync pass that failed. */
public enum class SyncStage { TARGET, SCAN, ACCOUNT_HEIGHT }

public enum class FailureCategory { TLS, TIMEOUT, NETWORK, DATABASE, OTHER }
