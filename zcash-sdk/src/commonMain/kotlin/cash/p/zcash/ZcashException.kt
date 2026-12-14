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

    /** Set when ZIP 219 rejected a Sapling deposit at or after NU8 activation. */
    public val saplingPoolClosed: Boolean
        get() = "[sapling-closed]" in message.orEmpty()

    /** Set when ZIP 273 rejected a post-quantum receiver not yet supported by the SDK. */
    public val postQuantumAddress: Boolean
        get() = "[post-quantum-address]" in message.orEmpty()

    private fun refusalCode(marker: Regex): String? = marker.find(message.orEmpty())?.groupValues?.get(1)
}

private val EXTERNAL_SIGNING_MARKER = Regex("""\[external-signing:([a-z-]+)]""")
private val TEX_MARKER = Regex("""\[tex:([a-z-]+)]""")

/** Starts the tail the native side appends to a database error. */
private const val SQLITE_LOG_MARKER = " [sqlite: "

/** The step of a sync pass that failed. */
public enum class SyncStage { TARGET, SCAN, ACCOUNT_HEIGHT }

public enum class FailureCategory { TLS, TIMEOUT, NETWORK, DATABASE, OTHER }
