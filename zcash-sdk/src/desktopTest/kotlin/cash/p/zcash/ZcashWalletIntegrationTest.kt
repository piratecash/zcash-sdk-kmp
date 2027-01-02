package cash.p.zcash

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.math.BigInteger
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.text.Normalizer
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import kotlin.io.path.absolutePathString
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking

/** Published BIP-39 test vector (all-zero entropy) — never holds funds. */
private const val TEST_PHRASE =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

private const val BIRTH_HEIGHT = 2_000_000

/** No server listens here: the suite is offline unless a test starts its own. */
private const val UNREACHABLE_URL = "http://127.0.0.1:1"

/** Tip [LoopbackZebra] reports, high enough that every discovery window ends above [BIRTH_HEIGHT]. */
private const val LOOPBACK_TIP = 2_000_100

/** Long enough that a whole batch is on the wire before the first probe is answered. */
private const val PROBE_HOLD_MILLIS = 150L

private val JSONRPC_METHOD = Regex(""""method"\s*:\s*"([^"]*)"""")
private val JSONRPC_ID = Regex(""""id"\s*:\s*("[^"]*"|[0-9]+)""")

/** NU8 activates at 3 685 000: a one-block sync from here reaches a chain with Sapling closed. */
private const val NU8_TIP = 3_685_001

/** An empty block: version 4, zero hashes, a time, and neither a solution nor transactions. */
private val EMPTY_BLOCK_HEX = "04000000" + "00".repeat(96) + "00f15365" + "00".repeat(36) + "0000"

private const val EMPTY_TREES =
    """{"hash":"0000000000000000000000000000000000000000000000000000000000000000",""" +
        """"sapling":{"commitments":{"finalState":"000000"}},"orchard":{"commitments":{"finalState":"000000"}},""" +
        """"ironwood":{"commitments":{"finalState":"000000"}}}"""

/** What [LoopbackZebra] answers on a chain at [NU8_TIP] whose last block pays [zatoshi] to [address]. */
private fun chainPaying(address: String, zatoshi: Long): (String, String) -> String? {
    val value = zatoshi.toULong().toString(16).padStart(16, '0').chunked(2).reversed().joinToString("")
    val output = "01${value}1976a914${pubKeyHash(address)}88ac"
    val transaction = FOREIGN_TRANSACTION_HEX.dropLast(10) + output + "00000000"
    return { method, body ->
        when (method) {
            "getblockcount" -> "$NU8_TIP"
            "getaddresstxids" -> if (address in body) "[\"${"ab".repeat(32)}\"]" else "[]"
            "getrawtransaction" -> """{"hex":"$transaction","height":$NU8_TIP}"""
            "getblock" -> "\"$EMPTY_BLOCK_HEX\""
            "z_gettreestate" -> EMPTY_TREES
            else -> null
        }
    }
}

/** The hash inside a Base58Check P2PKH address: two version bytes before it, a checksum after. */
private fun pubKeyHash(address: String): String =
    address.fold(BigInteger.ZERO) { number, char ->
        number * BigInteger.valueOf(58) + BigInteger.valueOf(BASE58.indexOf(char).toLong())
    }.toString(16).padStart(52, '0').substring(4, 44)

private const val BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

/** Sapling and P2PKH receivers, no Orchard: unified_address vector 0 of the public zcash-test-vectors. */
private const val SAPLING_AND_TRANSPARENT_UA =
    "u1l8xunezsvhq8fgzfl7404m450nwnd76zshscn6nfys7vyz2ywyh4cc5daaq0c7q2su5lqfh23sp7fkf3kt27ve5948mzpfdvckzaect2" +
        "jtte308mkwlycj2u0eac077wu70vqcetkxf"

/**
 * A Zebra stand-in on loopback that answers the JSON-RPC calls a discovery walk makes and records
 * how many address probes were ever on the wire at once, and which methods it was asked.
 * [answer] gives the result for a method and its request body, or `null` for the default one.
 */
private class LoopbackZebra(private val answer: (String, String) -> String? = { _, _ -> null }) : AutoCloseable {
    private val asked = ConcurrentLinkedQueue<String>()
    private val inFlight = AtomicInteger()
    private val peakSeen = AtomicInteger()
    private val executor = Executors.newCachedThreadPool()
    private val server: HttpServer =
        HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            executor = this@LoopbackZebra.executor
            createContext("/") { exchange -> exchange.answer() }
            start()
        }

    val url: String get() = "http://127.0.0.1:${server.address.port}"

    val peak: Int get() = peakSeen.get()

    val methods: List<String> get() = asked.toList()

    val addressProbes: Int get() = methods.count { it == "getaddresstxids" }

    override fun close() {
        server.stop(0)
        executor.shutdownNow()
    }

    private fun HttpExchange.answer() {
        val body = requestBody.use { it.readBytes() }.decodeToString()
        val method = JSONRPC_METHOD.find(body)?.groupValues?.get(1).orEmpty()
        val id = JSONRPC_ID.find(body)?.groupValues?.get(1) ?: "\"1\""
        asked += method
        val own = answer(method, body)?.let { """{"result":$it,"error":null,"id":$id}""" }
        val payload = (own ?: when (method) {
            "getblockcount" -> """{"result":$LOOPBACK_TIP,"error":null,"id":$id}"""
            "getaddresstxids" -> {
                peakSeen.accumulateAndGet(inFlight.incrementAndGet(), ::maxOf)
                Thread.sleep(PROBE_HOLD_MILLIS)
                inFlight.decrementAndGet()
                """{"result":[],"error":null,"id":$id}"""
            }
            "z_gettreestate" -> """{"result":{"hash":"${"00".repeat(32)}"},"error":null,"id":$id}"""
            // Printed so a failing run names whatever else the path needs before it is answered.
            else -> {
                println("LoopbackZebra: unanswered JSON-RPC method '$method'")
                """{"result":null,"error":{"code":-32601,"message":"unanswered"},"id":$id}"""
            }
        }).encodeToByteArray()
        responseHeaders.add("Content-Type", "application/json")
        sendResponseHeaders(200, payload.size.toLong())
        responseBody.use { it.write(payload) }
    }
}

/**
 * A v6 transaction spending outpoint `01..01:0` — an input no wallet in this suite owns.
 * Byte-for-byte the vector the Rust `transparent_transaction()` test helper builds.
 */
private const val FOREIGN_TRANSACTION_HEX =
    "0600008098b684d85b16a537000000000000000001010101010101010101010101010101" +
        "01010101010101010101010101010101010000000000ffffffff0000000000"

/** The mainnet TEX address of the P2PKH hash `04` × 20; nobody holds its key. */
private const val TEX_ADDRESS = "tex1qszqgpqyqszqgpqyqszqgpqyqszqgpqyqjdl25"

/** A swap text of 80 bytes, the longest a node relays. */
private val OP_RETURN_TEXT = "=:r:".padEnd(80, 'x')

private fun String.hexToBytes(): ByteArray =
    chunked(2).map { it.toInt(16).toByte() }.toByteArray()

/**
 * A transparent-only PCZT package: one recipient output and one change output (scope 1,
 * dindex 3). Byte-for-byte the vector the Rust `labeled_transparent_pczt_bytes()` test helper
 * builds, packed with `pack_transaction`.
 */
private const val TRANSPARENT_SIGNING_FIXTURE_HEX =
    "4f0200000000000050435a5401000000058ace9cb502b4a1db960c0100c8e16785010000010102030405060708090a0b" +
        "0c0d0e0f101112131415161718191a1b1c1d1e1f200000000000b0ea011976a9141dca7033f3ce0b62f794ef26b4ca24" +
        "52f7b715cf88ac00000101027fa517bb858426db1571d0a63ebb792d9bfae95d7647d63b59c1dabbdc489e6200000000" +
        "000000000000000000000000000000000000000000000000000000000200000000011dca7033f3ce0b62f794ef26b4ca" +
        "2452f7b715cf21027fa517bb858426db1571d0a63ebb792d9bfae95d7647d63b59c1dabbdc489e6200020664696e6465" +
        "7804000000000573636f7065040000000002904e1976a914090909090909090909090909090909090909090988ac0000" +
        "012374314a684e7571797054505a75357664636a737647487a62544372546439587774727500904e1976a914c226cc64" +
        "61fa07c7e4e4a56e1a09049335f00d9d88ac000103905ed35a5990c9bdb8aeedfdc956bb3ff0bc931c9d7600b48e1ab0" +
        "30683f89f400000000000000000000000000000000000000000000000000000000000000000201030003076164647265" +
        "7373237431626142614b3146786f3247704667453534736a645a56724d7036473665676b43770664696e646578040300" +
        "00000573636f706504010000000000000000000000000000000000000000000000000000000000000000000000000000" +
        "010000000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000" +
        "000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000" +
        "000000000000000000000000000000000000000000000000000000000000000000000000"

/**
 * A package spending one post-quantum coin of [TEST_PHRASE]'s account 0 to a transparent address:
 * what the Rust `plan_tests` planner builds for `pq_coin(1_000_000)` paying 300,000, packed with
 * `pack_transaction`.
 */
private const val PQ_SPEND_FIXTURE_HEX =
    "340100000000000050435a540300000007a0c69ebc0892e184970401008bf6e001904e0085010000010001e0a7121976" +
        "a9149564d9fed247986b15a2f57d0b3b032eeb28476c88ac000001237431585658574376704d67427655616564345844" +
        "7157746751674a53753147687a3746000177777777777777777777777777777777777777777777777777777777777777" +
        "770000000000c0843d0001f5c5c307775257e164331e634c8b97fdca91b9c926e395a81cd3c758d9de8ea7012a286169" +
        "1b20974843ac91e8022c542c13ef9e681a2ab6eaf8074b5c041af2e888f6704df28b00628bbbba00000001d08e2a0001" +
        "f5c5c307775257e164331e634c8b97fdca91b9c926e395a81cd3c758d9de8ea700000000010000000001000000000000" +
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" +
        "000000000000000000000000000000000000000000000000000000000000000000000000010000000000"

/** Speculos' default seed: what the Ledger emulator holds, never funds. */
private const val SPECULOS_PHRASE =
    "glory promote mansion idle axis finger extra february uncover one trip resource lawn turtle " +
        "enact monster seven myth punch hobby comfort wild raise skin"

/** app-zcash `tests/standalone/test_pubkey_cmd.py`: the device's GET_VK answer for account 0. */
private const val DEVICE_UFVK_ACCOUNT_0 =
    "uview1zkk7f8hp2m5v09kq7h29vkgngwhhvgy2ey32cy5j0kp69g7ju2vqjvnue03u99z382rtkgvj3f8vtqdtxfxvgjy" +
        "tezgt39dqc0lyt2sj084jdq4md69snc3wxdcl8uah8sxw3rrt9pnxnfl3r4xnczapts7gr4l0cuell7dcjv36gkdcsl4a" +
        "xps827xt6fgmfl78zlhddec72tn2p0eqnpkuy7a08puhj97v0ahxuqlyzmyqtldqnc0p3696d9ww8x6mpd56mz6w32twr" +
        "yevru2rx34lf8dtqsp50gar"

/** The same source: the device's GET_SHIELD_ADDR answer for account 0 (Orchard only, index 0). */
private const val DEVICE_ORCHARD_ADDRESS_ACCOUNT_0 =
    "u1u2h4ce7e2cn3z4nzur95muq2dl4da9x8h8kdp2l80gm9nl9raj8zzpx79ycjnfvar4v5exea5pqr5y9qsnlp0cdunw" +
        "f9yjjx5c4q7ar9"

/** [DEVICE_TRANSPARENT_ADDRESS_ACCOUNT_0] and [DEVICE_ORCHARD_ADDRESS_ACCOUNT_0] in one address. */
private const val DEVICE_FULL_UA_ACCOUNT_0 =
    "u1aksa6qhkgrrxgy9mqytycg46xjglqpw7kdvgp6jv8zxcttp9g2w20pc424vrwdlpe06js3wfewtn4pjl8v5744mea56" +
        "d4cxnl2x5n6xtq8sqvul2xnaqw4pqyrzjwxk7ujzfq69pzrm"

/** `m/44'/133'/0'/0/0` of [SPECULOS_PHRASE]: what speculos returned, derived independently with embit. */
private const val DEVICE_TRANSPARENT_ADDRESS_ACCOUNT_0 = "t1LBsxhHpmugntmxBVBNh6MSvq2CmUE6g9X"

private const val HARDENED = 0x8000_0000L

/** BIP-39 passphrase, the "25th word": a different wallet from the very same phrase. */
private const val TEST_PASSPHRASE = "pepper"

private const val TEST_PHRASE_PASSPHRASE_USK_SHA256 =
    "fe58e5f0215f80de0fd298d04c27192dd6ffc0c0848b7f6ddae6704588962163"

/** BIP-44 `m/44'/133'/0'/0/3` of the BIP-39 seed of [TEST_PHRASE] with [TEST_PASSPHRASE]. */
private const val TEST_PHRASE_PASSPHRASE_TRANSPARENT = "t1WaKiZ8GaKjV8seRko8T5j8s4UXTZcGBPi"

/**
 * Cross-vendor vector: the ECC SDK derives these receivers from [ECC_PHRASE] with an empty
 * passphrase (`app/src/androidTest/.../ZcashAddressDerivationTest.kt`). Holds no funds.
 */
private const val ECC_PHRASE =
    "deputy visa gentle among clean scout farm drive comfort patch skin salt ranch cool ramp " +
        "warrior drink narrow normal lunch behind salt deal person"
private const val ECC_TRANSPARENT_RECEIVER = "t1WksXp7ci6XkPNkEHNkFfzQXbRpBCQw7kW"
private const val ECC_SAPLING_RECEIVER =
    "zs1yc4sgtfwwzz6xfsy2xsradzr6m4aypgxhfw2vcn3hatrh5ryqsr08sgpemlg39vdh9kfupx20py"

/** The address the ECC SDK shows for [ECC_PHRASE]: transparent, Sapling and Orchard, at diversifier index 1. */
private const val ECC_FULL_UA =
    "u1t23erzgkn7c6c2jn66rspl4m45lg8rn3f7mn7le4yxk7693wr7sgx472jn95s00x8kx3hct5ej4tf76k59dfhsd809t" +
        "7mzt9ldzw8f5083fw4xqvxfshl9u7ed2wyv6ypmzny0px0nvszslr5kr7fgk2zgfnlycddzqak4adsqjdzp76y7fl0k4y" +
        "gamjr43t6rpxsf6xql8g20rdk0h"

/** The Orchard receiver of [ECC_FULL_UA] alone. */
private const val ECC_ORCHARD_UA =
    "u183wc6cmkakk03cden5ja9f8wyypkm8dxlxn0vf2e7lhwm3a0d0c3tjk35wmtzhqymnm2r8g8sw2da2c7u8fr6r3cfye" +
        "wf6g0hgq7lsvy"

/** ZIP-320 form of [ECC_TRANSPARENT_RECEIVER] — the one address kind nothing else here produces. */
private const val ECC_TEX_RECEIVER = "tex134f6aaltdxvueh5uwl65wwfr5n2jr4fmcakzpq"

/** Synthetic ZIP-273 PQ-only Mainnet Revision-2 UA. */
private const val PQ_ONLY_UA =
    "tu12ch8kwtq6fmweted3urvy66fur9zmggkzemhmn9vz4cf80hz7fc33uvhsgefkvjcryd6gygsu4qwjhyvwgrw5gxm"

/** Combined Mainnet Revision-2 UA holding TEST_PHRASE Orchard + ZIP-273 PQ receiver. */
private const val COMBINED_ORCHARD_PQ_UA =
    "tu1tj66m08f3dsmxvxr55ptyrc5kx0tns4x9u8s86eeej2g24mdznpj7s9zsk8ue8qugwaxt6a4gxf35hkupmj6kt" +
        "zn3hhk3wnjrap2d4e7qyju643uuygcagd0040qv7f55hklgt4z75a8y3d4936ggj4mngrhjv33"

/** Revision-2 Mainnet UAs carrying ZIP-316 expiry metadata or no shielded/PQ receiver. */
private const val EXPIRING_HEIGHT_UA =
    "tu1af2kydc8kwzhcsuxhjgu4m2huaxuqs0zlvjgrgt8e9ph6rffww77f0ku8sseemydeghsytju28357y0t5rtmfn" +
        "ttnenfz694f3j2mp0ydnx337qxhhl0r8mvmgjlxqtgjm8ned6thc9cnwgtwjp3j"
private const val EXPIRING_TIME_UA =
    "zu1ylns4vns8hwvy7zpd0vkh8akt3xqnpfyykeq54ctl6nhzjul45sllszygurcemeamnj7etyhuaqpk2e7eyp9v6z" +
        "fmjnuqtjmluplch6atvkuk68zaq90t822"
private const val TRANSPARENT_ONLY_R2_UA =
    "tu1metd3stt9v4wfdtt70art568ltxlrwjn0pry6r8sdxkr69w5j5xj7qz43a0sz2dppuw"

/** Pinned in the Rust tests too: both sides must derive the very same spending key. */
private const val TEST_PHRASE_USK_SHA256 =
    "3fabc1d61f40e5cb045261c10c1e0c559f48f7305d19c4200716424846fd1285"

/** Unified full viewing key of [TEST_PHRASE], account 0 — watch-only, holds no spending material. */
private const val TEST_UFVK =
    "uview1qggz6nejagvka9wtm9r7xf84kkwy4cc0cgchptr98w0cyz33cj4958q5ulkd32nz2u3s0sp9yhcw7tu2n3n" +
        "lw9x6ulghyd2zgc857tnzme2zpr3vn24zhtm2rjduv9a5zxlmzz404n7l0k69gmu4tfn2g3vpcn03rhz63e3l" +
        "92fn8gra37tyly7utvgveswl20vz23pu84rc2nyqess38wvlgr2xzyhgj232ne5qutpe6ql6ghzetdy7pfzcm" +
        "dzd5gd5dnwk25fwv7nnzmnty7u5ax3nzzgr6pdc905ckpd0s9v2cvn7e03qm7r46e5ngax536ywz7zxjptymm" +
        "90px0rhvmqtwvttuy6d7degly023lqvskclk6mezyt69dwu6c4tfzrjgq4uuh5xa9m5dclgatykgtrrw268qe" +
        "5pldfkx73f2kd5yyy2tjpjql92pa6tsk2nh2h88q23nee9z379het4akl6haqmuwf9d0nl0susg4tnxyk"

/** Account-level (m/44'/133'/0') transparent extended private key of [TEST_PHRASE] — spends. */
private const val TEST_XPRV =
    "xprv9yMAh5zLARRVxiM7BXEzJ2t6WbW7dbm8G765ctzqhjYqW9GAtei2NjQyYmDsoVoWxTdfY5D1uDAm58bcTb35GH" +
        "TxKRCVzpv42SfuxTfPTCm"

/** Account-level transparent extended public key of [TEST_PHRASE] — watch-only. */
private const val TEST_XPUB =
    "xpub6DXuQW17LykdVpnmb4Vu3mocrZtUdokvLqTNZXDUDLvMVutc92kNKTJUpr7QzurmRGgdDfVSx6RgYCEi4C1M" +
        "NmZfwvXaVDn5R6noWao5gzw"

/** Account-level Sapling extended spending key of [TEST_PHRASE] — spends the shielded pool. */
private const val TEST_SAPLING_ESK =
    "secret-extended-key-main1q00pkhghqqqqpqpjr7aphsx37860r2y85wfgq66meql6jw69ls69aztxjhq8cmn" +
        "jdhc9v7jnk3utf4g66ddp6cll6fw0vqthr9vnczdjqkxyelkjxgtq2a5g5w6ngqj4rnewvnf3ehh7fzftv4jpkgz" +
        "rtv4jqjej6zdge4gr0se3lftqty8gvymk3097nzt4mdy34ftxea0yfwg84tgmyjckvpngs4zkwfleqwvd9n870zk" +
        "jgt5d5s4uxyqcwsh8t298lgl5vf95g9qdtz6vv"

/** Account-level Sapling extended full viewing key of [TEST_PHRASE] — watch-only. */
private const val TEST_SAPLING_EFVK =
    "zxviews1q00pkhghqqqqpqpjr7aphsx37860r2y85wfgq66meql6jw69ls69aztxjhq8cmnjd5k8kq2gx555yanx" +
        "7mv0hsgyw8nn4dmsl44afssw5whnkfqxrgcs343rpv59a97w4320fa3m6jderp4y8rhywd3edkvqetmt9wtde7yx" +
        "0se3lftqty8gvymk3097nzt4mdy34ftxea0yfwg84tgmyjckvpngs4zkwfleqwvd9n870zkjgt5d5s4uxyqcwsh8" +
        "t298lgl5vf95g9qw2wx7h"

/** A Sapling spending key of the wrong network: well-formed, only its HRP differs. */
private const val TEST_FOREIGN_SAPLING_ESK =
    "secret-extended-key-test1q00pkhghqqqqpqpjr7aphsx37860r2y85wfgq66meql6jw69ls69aztxjhq8cmn" +
        "jdhc9v7jnk3utf4g66ddp6cll6fw0vqthr9vnczdjqkxyelkjxgtq2a5g5w6ngqj4rnewvnf3ehh7fzftv4jpkgz" +
        "rtv4jqjej6zdge4gr0se3lftqty8gvymk3097nzt4mdy34ftxea0yfwg84tgmyjckvpngs4zkwfleqwvd9n870zk" +
        "jgt5d5s4uxyqcwsh8t298lgl5vf95g9qxhxc5v"

private val TEST_DB_KEY = ByteArray(32) { it.toByte() }

/** Header of every unencrypted SQLite file; SQLCipher stores random salt there instead. */
private val SQLITE_MAGIC = "SQLite format 3\u0000".toByteArray(Charsets.US_ASCII)

/**
 * End-to-end against the real native library, entirely offline: account creation, listing,
 * address derivation and balance all run on the local database.
 */
class ZcashWalletIntegrationTest {

    @Test
    fun restoreAccount_publishedTestVector_isListedWithItsBirthHeight() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

        val accounts = wallet.accounts()
        assertEquals(1, accounts.size)
        assertEquals(id, accounts.single().id)
        assertEquals("vector", accounts.single().name)
        assertEquals(BIRTH_HEIGHT, accounts.single().birthHeight)
    }

    @Test
    fun addresses_restoredAccount_hasUnifiedAndItsReceivers() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

        val addresses = wallet.addresses(id)
        assertTrue(assertNotNull(addresses.unified).startsWith("u1"))
        assertTrue(assertNotNull(addresses.sapling).startsWith("zs1"))
        assertTrue(assertNotNull(addresses.transparent).startsWith("t1"))
    }

    @Test
    fun balance_freshAccount_isZeroInEveryPool() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

        val balance = wallet.balance(id, confirmations = 0)
        assertEquals(0L, balance.total)
        Pool.entries.forEach { assertEquals(Balance(), balance[it], "pool $it") }
    }

    @Test
    fun balance_unsyncedAccount_confirmationThresholdIsAcceptedByTheNativeLayer() =
        withWallet { wallet ->
            val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

            val balance = wallet.balance(id, confirmations = 10)

            assertEquals(0L, balance.total)
            assertEquals(0L, balance.available)
        }

    @Test
    fun balance_negativeConfirmations_isRejectedBeforeTheNativeCall() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

        assertFailsWith<IllegalArgumentException> { wallet.balance(id, confirmations = -1) }
    }

    @Test
    fun maxSpendable_freshAccount_isZeroForEverySourcePool() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

        val sourcePools = listOf(
            PoolSet.of(Pool.TRANSPARENT),
            PoolSet.of(Pool.SAPLING),
            PoolSet.of(Pool.ORCHARD, Pool.IRONWOOD),
            PoolSet.ALL,
        )

        sourcePools.forEach {
            assertEquals(0L, wallet.maxSpendable(id, it, confirmations = 0), "pools ${it.toList()}")
        }
    }

    @Test
    fun maxSpendable_negativeConfirmations_isRejectedBeforeTheNativeCall() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

        assertFailsWith<IllegalArgumentException> {
            wallet.maxSpendable(id, PoolSet.ALL, confirmations = -1)
        }
    }

    @Test
    fun nextTransparentAddress_calledTwice_yieldsTwoUnusedAddresses() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)
        val own = assertNotNull(wallet.addresses(id).transparent)

        val first = assertNotNull(wallet.nextTransparentAddress(id))
        val second = assertNotNull(wallet.nextTransparentAddress(id))

        assertTrue(first.startsWith("t1"))
        assertTrue(second.startsWith("t1"))
        assertNotEquals(first, second)
        assertNotEquals(own, first)
        assertNotEquals(own, second)
    }

    @Test
    fun nextTransparentAddress_calledConcurrently_neverHandsOutTheSameAddressTwice() =
        withWallet { wallet ->
            val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)
            val callers = 8

            val addresses = coroutineScope {
                List(callers) { async { wallet.nextTransparentAddress(id) } }.awaitAll()
            }

            assertEquals(callers, addresses.filterNotNull().distinct().size)
        }

    @Test
    fun nextTransparentAddress_afterGenerating_theAccountKeepsItsOwnAddresses() =
        withWallet { wallet ->
            val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)
            val before = wallet.addresses(id)

            wallet.nextTransparentAddress(id)

            assertEquals(before, wallet.addresses(id))
        }

    @Test
    fun nextUnusedTransparentAddress_onAFreshAccount_returnsTheFirstAddress() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)
        val own = assertNotNull(wallet.addresses(id).transparent)

        val answer = assertNotNull(wallet.nextUnusedTransparentAddress(id, excluded = emptyList()))

        assertEquals(own, answer.address)
        assertFalse(answer.certified)
        assertEquals(0, answer.gap)
    }

    @Test
    fun nextUnusedTransparentAddress_withTheAnswerExcluded_returnsTheNextOne() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)
        val first = assertNotNull(wallet.nextUnusedTransparentAddress(id, excluded = emptyList()))

        val second =
            assertNotNull(wallet.nextUnusedTransparentAddress(id, excluded = listOf(first.address)))

        assertTrue(second.address.startsWith("t1"))
        assertNotEquals(first.address, second.address)
    }

    @Test
    fun nextUnusedTransparentAddress_withAFloor_returnsTheIndexPastIt() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

        val answer = assertNotNull(wallet.nextUnusedTransparentAddress(id, emptyList(), minIndexExclusive = 5))

        assertEquals(6, wallet.transparentAddressIndex(id, answer.address))
    }

    @Test
    fun nextUnusedTransparentAddress_negativeFloor_isRejectedBeforeTheNativeCall() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

        assertFailsWith<IllegalArgumentException> {
            wallet.nextUnusedTransparentAddress(id, emptyList(), minIndexExclusive = -1)
        }
    }

    @Test
    fun nextUnusedTransparentAddress_floorAtTheLastIndex_isRejectedBeforeTheNativeCall() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

        assertFailsWith<IllegalArgumentException> {
            wallet.nextUnusedTransparentAddress(id, emptyList(), minIndexExclusive = Int.MAX_VALUE)
        }
    }

    @Test
    fun reserveTransparentAddressesThrough_freshAccount_storesOnlyTheMissingRows() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)
        assertEquals(0, wallet.highestStoredTransparentAddressIndex(id))

        assertEquals(3, wallet.reserveTransparentAddressesThrough(id, 3))
        assertEquals(0, wallet.reserveTransparentAddressesThrough(id, 3))

        assertEquals(3, wallet.highestStoredTransparentAddressIndex(id))
        assertNull(wallet.highestUsedTransparentAddressIndex(id))
    }

    @Test
    fun reserveTransparentAddressesThrough_negativeIndex_isRejectedBeforeTheNativeCall() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

        assertFailsWith<IllegalArgumentException> { wallet.reserveTransparentAddressesThrough(id, -1) }
    }

    @Test
    fun discoverTransparentAddressRange_emptyOrNegativeRange_isRejectedBeforeTheNativeCall() =
        withWallet { wallet ->
            val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

            assertFailsWith<IllegalArgumentException> { wallet.discoverTransparentAddressRange(id, 5, 5) }
            assertFailsWith<IllegalArgumentException> { wallet.discoverTransparentAddressRange(id, -1, 5) }
        }

    @Test
    fun transparentCoverage_onAFreshAccount_reportsUncertified() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

        val coverage = wallet.transparentCoverage(id)

        assertFalse(coverage.certified)
        assertEquals(0, coverage.gap)
        assertEquals(0L, coverage.trim)
    }

    @Test
    fun transparentBalance_freshAccount_isZero() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)
        val address = assertNotNull(wallet.nextTransparentAddress(id))

        assertEquals(0L, wallet.transparentBalance(id, address))
    }

    @Test
    fun transparentBalance_addressOfAnotherWallet_isZeroRatherThanAnError() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

        assertEquals(0L, wallet.transparentBalance(id, ECC_TRANSPARENT_RECEIVER))
    }

    @Test
    fun transparentBalance_blankAddress_isRejectedBeforeTheNativeCall() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

        assertFailsWith<IllegalArgumentException> { wallet.transparentBalance(id, " ") }
    }

    @Test
    fun migrationStatus_freshAccount_hasNothingToMigrate() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

        assertEquals(
            MigrationStatus(
                phase = MigrationPhase.COMPLETE,
                standardNotes = 0,
                nonStandardNotes = 0,
                migratedNotes = 0,
            ),
            wallet.migrationStatus(id),
        )
    }

    @Test
    fun migrationStep_unreachableServer_failsWithAZcashException() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)
        val key = ZcashSdk.deriveSpendingKey(TEST_PHRASE, ZcashNetwork.MAIN)

        assertFailsWith<ZcashException> { wallet.migrationStep(id, key) }
        Unit
    }

    @Test
    fun mempool_unreachableServer_endsTheFlowWithTheConnectionFailure() = withWallet { wallet ->
        wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

        val failure = assertFailsWith<ZcashException> { wallet.mempool().collect { } }

        // The exact reason matters: a native panic would surface as a ZcashException too.
        // The OS wording of a refused connection is not portable, the tonic prefix is.
        assertTrue(failure.message.orEmpty().contains("tcp connect error"), failure.message)
    }

    @Test
    fun mempool_leavingTheFlow_releasesTheRunForTheNextCollection() = withWallet { wallet ->
        wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

        val first = assertFailsWith<ZcashException> { wallet.mempool().collect { } }
        val second = assertFailsWith<ZcashException> { wallet.mempool().collect { } }

        // A leaked run would fail the second collection with "mempool is already running".
        assertEquals(first.message, second.message)
    }

    @Test
    fun databaseStats_afterOpeningWallet_countsAtLeastOneOpen() = withTempDir { directory ->
        val before = ZcashSdk.databaseStats().opens

        openWallet(directory.resolve("wallet.db").absolutePathString()).close()

        assertTrue(ZcashSdk.databaseStats().opens > before)
    }

    @Test
    fun databaseStats_afterOpeningWallet_listsItsPoolAndNonNegativeLastSeq() = withTempDir { directory ->
        val path = directory.resolve("wallet.db").absolutePathString()

        openWallet(path).close()

        val stats = ZcashSdk.databaseStats()
        assertTrue(stats.pools.any { it.path == path }, stats.pools.toString())
        assertTrue(stats.lastSeq >= 0L)
    }

    @Test
    fun releaseDatabase_afterClose_letsTheDatabaseFilesBeDeleted() = withTempDir { directory ->
        val path = directory.resolve("wallet.db").absolutePathString()
        openWallet(path, dbKey = ByteArray(32) { 7 }).apply { accounts() }.close()

        assertTrue(ZcashWallet.releaseDatabase(path, 10.seconds))

        // Windows refuses to delete a file SQLite still holds; Unix would unlink it anyway.
        listOf("", "-wal", "-shm", "-journal").forEach { suffix -> Files.deleteIfExists(Path.of(path + suffix)) }
        assertFalse(Files.exists(Path.of(path)))
    }

    @Test
    fun releaseDatabase_walletStillOpen_refusesAndTheWalletKeepsWorking() = withTempDir { directory ->
        val path = directory.resolve("wallet.db").absolutePathString()
        val wallet = openWallet(path)
        try {
            assertFalse(ZcashWallet.releaseDatabase(path, 10.seconds))
            wallet.accounts()
        } finally {
            wallet.close()
        }

        assertTrue(ZcashWallet.releaseDatabase(path, 10.seconds))
    }

    @Test
    fun releaseDatabase_inAFreshProcess_returnsTrueWithoutLoadingTheLibrary() {
        val path = Path.of(System.getProperty("java.io.tmpdir"), "never-opened-wallet.db").toString()
        val java = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        // The child's output never enters the report: the JVM may echo inherited options, credentials included.
        // A file, not a pipe: verbose inherited JVM logging would fill a pipe and block the child.
        val output = Files.createTempFile("zcash-release-child", ".txt").toFile()
        try {
            val process = ProcessBuilder(
                java, "-cp", System.getProperty("java.class.path"), "cash.p.zcash.ReleaseDatabaseInFreshProcessKt", path,
            ).redirectError(ProcessBuilder.Redirect.DISCARD).redirectOutput(output).start()

            assertTrue(process.waitFor(60, TimeUnit.SECONDS), "the child JVM did not finish")
            val result = output.readLines().lastOrNull()
            assertTrue(result == "released=true loaded=false", "child exit code ${process.exitValue()}")
        } finally {
            output.delete()
        }
    }

    @Test
    fun open_inMissingDirectory_messageCarriesSqliteLogWithoutPath() = withTempDir { directory ->
        val dbPath = directory.resolve("missing").resolve("wallet_7.sqlite3").absolutePathString()

        val failure = assertFailsWith<ZcashException> { openWallet(dbPath) }

        val message = failure.message.orEmpty()
        assertEquals(FailureCategory.DATABASE, failure.category, message)
        assertTrue(message.contains("[sqlite: "), message)
        // SQLite's own os-layer entry, which only the installed log callback records: unix `open(`,
        // Windows `winOpen(`.
        assertTrue(message.contains("open(", ignoreCase = true), message)
        assertFalse(message.contains(directory.absolutePathString()), message)
        assertFalse(message.contains(directory.fileName.toString()), message)
        assertFalse(message.contains("wallet_7"), message)
    }

    @Test
    fun deleteAccount_afterRestore_leavesNoAccounts() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

        wallet.deleteAccount(id)

        assertTrue(wallet.accounts().isEmpty())
    }

    @Test
    fun restoreAccount_blankKey_isRejectedBeforeTheNativeCall() = withWallet { wallet ->
        assertFailsWith<IllegalArgumentException> { wallet.restoreAccount(name = "blank", key = " ") }

        assertTrue(wallet.accounts().isEmpty())
    }

    @Test
    fun restoreAccount_noPools_isRejectedBeforeTheNativeCall() = withWallet { wallet ->
        assertFailsWith<IllegalArgumentException> {
            wallet.restoreAccount(name = "poolless", key = TEST_PHRASE, pools = PoolSet.NONE)
        }

        assertTrue(wallet.accounts().isEmpty())
    }

    @Test
    fun restoreAccount_poolsWithoutATransparentSaplingOrOrchardKey_areRejectedBeforeTheNativeCall() =
        withWallet { wallet ->
            listOf(
                PoolSet.of(Pool.POST_QUANTUM),
                PoolSet.of(Pool.IRONWOOD, Pool.POST_QUANTUM),
                PoolSet.of(Pool.IRONWOOD),
            ).forEach { pools ->
                assertFailsWith<IllegalArgumentException>("pools ${pools.toList()}") {
                    wallet.restoreAccount(name = "keyless", key = TEST_PHRASE, pools = pools)
                }
            }

            assertTrue(wallet.accounts().isEmpty())
        }

    @Test
    fun registerPostQuantumKey_ownSeed_isTheAddressTheAccountReports() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

        val registered = wallet.registerPostQuantumKey(id, bip39Seed(TEST_PHRASE))

        assertEquals(assertNotNull(wallet.addresses(id).postQuantum), registered)
    }

    @Test
    fun registerPostQuantumKey_foreignSeed_failsWithSeedMismatch() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

        val error = assertFailsWith<ZcashException> {
            wallet.registerPostQuantumKey(id, bip39Seed(TEST_PHRASE, passphrase = TEST_PASSPHRASE))
        }

        assertTrue(error.seedMismatch, error.message)
    }

    @Test
    fun deriveSeed_passphraseInNfc_isTheSeedTheAccountRestoredWithItOwns() = withWallet { wallet ->
        val nfc = "\u0439"
        val nfkd = Normalizer.normalize(nfc, Normalizer.Form.NFKD)
        val id = wallet.restoreAccount(
            name = "nfc",
            key = TEST_PHRASE,
            birthHeight = BIRTH_HEIGHT,
            passphrase = nfc,
        )

        val seed = ZcashSdk.deriveSeed(TEST_PHRASE, nfc)
        val registered = wallet.registerPostQuantumKey(id, seed)

        assertNotEquals(nfc, nfkd)
        assertContentEquals(seed, ZcashSdk.deriveSeed(TEST_PHRASE, nfkd))
        assertFalse(seed.contentEquals(bip39Seed(TEST_PHRASE, passphrase = nfc)))
        assertEquals(assertNotNull(wallet.addresses(id).postQuantum), registered)
    }

    @Test
    fun deriveSeed_blankPhrase_failsBeforeTheNativeCall() = runBlocking {
        assertFailsWith<IllegalArgumentException> { ZcashSdk.deriveSeed("   ") }
        Unit
    }

    @Test
    fun registerPostQuantumKey_accountWithoutASeed_isNull() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "watch-only", key = TEST_UFVK, birthHeight = BIRTH_HEIGHT)

        assertNull(wallet.registerPostQuantumKey(id, bip39Seed(TEST_PHRASE)))
        assertNull(wallet.addresses(id).postQuantum)
    }

    @Test
    fun sign_postQuantumSpend_signsOnlyWithTheAccountsOwnSeed() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)
        val key = ZcashSdk.deriveSpendingKey(TEST_PHRASE, ZcashNetwork.MAIN)
        val unsigned = PreparedTransaction(PQ_SPEND_FIXTURE_HEX.hexToBytes())

        val withoutSeed = assertFailsWith<ZcashException> { wallet.sign(id, unsigned, key) }
        val foreignSeed = assertFailsWith<ZcashException> {
            wallet.sign(id, unsigned, key, pqSeed = bip39Seed(TEST_PHRASE, passphrase = TEST_PASSPHRASE))
        }
        val signed = wallet.sign(id, unsigned, key, pqSeed = bip39Seed(TEST_PHRASE))

        assertTrue(withoutSeed.postQuantumKeyRequired, withoutSeed.message)
        assertTrue(foreignSeed.postQuantumKeyRequired, foreignSeed.message)
        assertContentEquals(
            byteArrayOf(0x07, 0x00, 0x00, 0x80.toByte()),
            wallet.extract(signed).copyOfRange(0, 4),
        )
    }

    @Test
    fun restoreAccount_unifiedFullViewingKey_yieldsAddressesAndAZeroBalance() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "watch-only", key = TEST_UFVK, birthHeight = BIRTH_HEIGHT)

        assertTrue(assertNotNull(wallet.addresses(id).unified).startsWith("u1"))
        assertEquals(0L, wallet.balance(id, confirmations = 0).total)
    }

    @Test
    fun viewingKey_accountRestoredFromThePhrase_isTheKnownUnifiedFullViewingKey() =
        withWallet { wallet ->
            val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

            assertEquals(TEST_UFVK, wallet.viewingKey(id))
        }

    @Test
    fun deriveSpendingKey_withoutOpeningAWallet_isDeterministicAndMatchesTheRustVector() =
        runBlocking {
            val key = ZcashSdk.deriveSpendingKey(TEST_PHRASE, ZcashNetwork.MAIN)

            assertEquals(TEST_PHRASE_USK_SHA256, sha256Hex(key))
            assertContentEquals(key, ZcashSdk.deriveSpendingKey(TEST_PHRASE, ZcashNetwork.MAIN))
        }

    @Test
    fun deriveTransparentAccountKey_withoutOpeningAWallet_isTheKnownAccountXprv() = runBlocking {
        assertEquals(TEST_XPRV, ZcashSdk.deriveTransparentAccountKey(TEST_PHRASE, ZcashNetwork.MAIN))
    }

    @Test
    fun deriveTransparentAccountKey_bip39Passphrase_yieldsADifferentKeyThanWithoutOne() =
        runBlocking {
            val peppered =
                ZcashSdk.deriveTransparentAccountKey(
                    TEST_PHRASE,
                    ZcashNetwork.MAIN,
                    passphrase = TEST_PASSPHRASE,
                )

            assertNotEquals(TEST_XPRV, peppered)
            assertTrue(ZcashSdk.isSpendingKey(peppered, ZcashNetwork.MAIN))
        }

    @Test
    fun deriveTransparentAccountKey_blankPhrase_failsBeforeTheNativeCall() = runBlocking {
        assertFailsWith<IllegalArgumentException> {
            ZcashSdk.deriveTransparentAccountKey("   ", ZcashNetwork.MAIN)
        }
        Unit
    }

    @Test
    fun deriveUfvk_withoutOpeningAWallet_matchesTheUfvkOfTheAccountRestoredFromTheSamePhrase() =
        withWallet { wallet ->
            val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

            assertEquals(wallet.viewingKey(id), ZcashSdk.deriveUfvk(TEST_PHRASE, ZcashNetwork.MAIN))
        }

    @Test
    fun deriveUfvk_bip39Passphrase_yieldsADifferentKeyThanWithoutOne() = runBlocking {
        val plain = ZcashSdk.deriveUfvk(TEST_PHRASE, ZcashNetwork.MAIN)

        assertNotEquals(
            plain,
            ZcashSdk.deriveUfvk(TEST_PHRASE, ZcashNetwork.MAIN, passphrase = TEST_PASSPHRASE),
        )
    }

    @Test
    fun deriveUfvk_blankPhrase_failsBeforeTheNativeCall() = runBlocking {
        assertFailsWith<IllegalArgumentException> { ZcashSdk.deriveUfvk("   ", ZcashNetwork.MAIN) }
        Unit
    }

    @Test
    fun deriveSpendingKey_invalidPhrase_failsWithAZcashException() = runBlocking {
        assertFailsWith<ZcashException> {
            ZcashSdk.deriveSpendingKey("not a seed phrase", ZcashNetwork.MAIN)
        }
        Unit
    }

    @Test
    fun deriveSpendingKey_negativeAccountIndex_isRejectedBeforeTheNativeCall() = runBlocking {
        assertFailsWith<IllegalArgumentException> {
            ZcashSdk.deriveSpendingKey(TEST_PHRASE, ZcashNetwork.MAIN, accountIndex = -1)
        }

        listOf(0, Int.MAX_VALUE).forEach { index ->
            val key = ZcashSdk.deriveSpendingKey(TEST_PHRASE, ZcashNetwork.MAIN, index)
            assertTrue(key.isNotEmpty(), "account index $index")
        }
    }

    @Test
    fun deriveSpendingKey_bip39Passphrase_yieldsADifferentKeyThanWithoutOne() = runBlocking {
        val plain = ZcashSdk.deriveSpendingKey(TEST_PHRASE, ZcashNetwork.MAIN)
        val peppered =
            ZcashSdk.deriveSpendingKey(TEST_PHRASE, ZcashNetwork.MAIN, passphrase = TEST_PASSPHRASE)

        assertNotEquals(sha256Hex(plain), sha256Hex(peppered))
        assertEquals(TEST_PHRASE_PASSPHRASE_USK_SHA256, sha256Hex(peppered))
        assertContentEquals(
            peppered,
            ZcashSdk.deriveSpendingKey(TEST_PHRASE, ZcashNetwork.MAIN, passphrase = TEST_PASSPHRASE),
        )
    }

    @Test
    fun deriveSpendingKey_emptyPassphrase_matchesNoPassphraseAtAll() = runBlocking {
        assertContentEquals(
            ZcashSdk.deriveSpendingKey(TEST_PHRASE, ZcashNetwork.MAIN),
            ZcashSdk.deriveSpendingKey(TEST_PHRASE, ZcashNetwork.MAIN, passphrase = ""),
        )
    }

    @Test
    fun deriveAddresses_withoutOpeningAWallet_matchTheRestoredAccount() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

        val derived = ZcashSdk.deriveAddresses(TEST_PHRASE, ZcashNetwork.MAIN)

        assertEquals(wallet.addresses(id), derived)
        val postQuantum = assertNotNull(derived.postQuantum)
        assertEquals(ZcashAddressKind.POST_QUANTUM, ZcashSdk.addressKind(postQuantum, ZcashNetwork.MAIN))
    }

    @Test
    fun deriveAddressesFromViewingKey_withoutOpeningAWallet_matchTheWatchOnlyAccount() =
        withWallet { wallet ->
            val id = wallet.restoreAccount(name = "watch-only", key = TEST_UFVK, birthHeight = BIRTH_HEIGHT)

            assertEquals(
                wallet.addresses(id),
                ZcashSdk.deriveAddressesFromViewingKey(TEST_UFVK, ZcashNetwork.MAIN),
            )
        }

    @Test
    fun deriveAddresses_eccVectorPhrase_deriveTheSameReceiversAsTheEccSdk() = runBlocking {
        val addresses = ZcashSdk.deriveAddresses(ECC_PHRASE, ZcashNetwork.MAIN)

        assertEquals(ECC_TRANSPARENT_RECEIVER, addresses.transparent)
        assertEquals(ECC_SAPLING_RECEIVER, addresses.sapling)
    }

    @Test
    fun addresses_everyWayToGetThem_unifiedHoldsOnlyTheOrchardReceiver() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "ecc", key = ECC_PHRASE, birthHeight = BIRTH_HEIGHT)
        val expected = Addresses(
            unified = ECC_ORCHARD_UA,
            sapling = ECC_SAPLING_RECEIVER,
            orchard = ECC_ORCHARD_UA,
            transparent = ECC_TRANSPARENT_RECEIVER,
            diversifierIndex = 1,
        )

        mapOf(
            "addresses" to wallet.addresses(id),
            "deriveAddresses" to ZcashSdk.deriveAddresses(ECC_PHRASE, ZcashNetwork.MAIN),
            "deriveAddressesFromViewingKey" to
                ZcashSdk.deriveAddressesFromViewingKey(wallet.viewingKey(id), ZcashNetwork.MAIN),
            "deriveAddressesFromKey" to ZcashSdk.deriveAddressesFromKey(ECC_PHRASE, ZcashNetwork.MAIN),
        ).forEach { (source, addresses) ->
            assertEquals(expected, addresses.copy(postQuantum = null), source)
        }
    }

    @Test
    fun addresses_accountWithoutOrchard_unifiedHoldsItsSaplingReceiver() = withWallet { wallet ->
        val id = wallet.restoreAccount(
            name = "sapling",
            key = TEST_PHRASE,
            birthHeight = BIRTH_HEIGHT,
            pools = PoolSet.of(Pool.SAPLING),
        )

        val addresses = wallet.addresses(id)

        assertNull(addresses.orchard)
        assertEquals(
            addresses.sapling,
            ZcashSdk.saplingOnlyAddress(assertNotNull(addresses.unified), ZcashNetwork.MAIN),
        )
    }

    @Test
    fun deriveAddresses_bip39Passphrase_yieldDifferentAddressesThanWithoutOne() = runBlocking {
        val plain = ZcashSdk.deriveAddresses(TEST_PHRASE, ZcashNetwork.MAIN)
        val peppered =
            ZcashSdk.deriveAddresses(TEST_PHRASE, ZcashNetwork.MAIN, passphrase = TEST_PASSPHRASE)

        assertNotEquals(plain.unified, peppered.unified)
        assertEquals(TEST_PHRASE_PASSPHRASE_TRANSPARENT, peppered.transparent)
    }

    @Test
    fun deriveAddresses_accountIndex_selectsADifferentAccountAndRejectsANegativeOne() = runBlocking {
        assertFailsWith<IllegalArgumentException> {
            ZcashSdk.deriveAddresses(TEST_PHRASE, ZcashNetwork.MAIN, accountIndex = -1)
        }

        assertNotEquals(
            ZcashSdk.deriveAddresses(TEST_PHRASE, ZcashNetwork.MAIN).unified,
            ZcashSdk.deriveAddresses(TEST_PHRASE, ZcashNetwork.MAIN, accountIndex = 1).unified,
        )
    }

    @Test
    fun deriveAddresses_invalidPhrase_failsWithAZcashException() = runBlocking {
        assertFailsWith<ZcashException> {
            ZcashSdk.deriveAddresses("not a seed phrase", ZcashNetwork.MAIN)
        }
        Unit
    }

    @Test
    fun deriveAddressesFromViewingKey_invalidKey_failsWithAZcashException() = runBlocking {
        assertFailsWith<ZcashException> {
            ZcashSdk.deriveAddressesFromViewingKey("not a viewing key", ZcashNetwork.MAIN)
        }
        Unit
    }

    @Test
    fun keyPools_phraseAndUnifiedFullViewingKey_encodeTransparentSaplingAndOrchard() {
        val expected = PoolSet.of(Pool.TRANSPARENT, Pool.SAPLING, Pool.ORCHARD)

        assertEquals(expected, ZcashSdk.keyPools(TEST_PHRASE, ZcashNetwork.MAIN))
        assertEquals(expected, ZcashSdk.keyPools(TEST_UFVK, ZcashNetwork.MAIN))
    }

    @Test
    fun keyPools_importedTransparentExtendedKey_encodesTransparentOnly() {
        val expected = PoolSet.of(Pool.TRANSPARENT)

        assertEquals(expected, ZcashSdk.keyPools(TEST_XPRV, ZcashNetwork.MAIN))
        assertEquals(expected, ZcashSdk.keyPools(TEST_XPUB, ZcashNetwork.MAIN))
    }

    @Test
    fun keyPools_importedSaplingKeys_encodeSaplingOnly() {
        val expected = PoolSet.of(Pool.SAPLING)

        assertEquals(expected, ZcashSdk.keyPools(TEST_SAPLING_ESK, ZcashNetwork.MAIN))
        assertEquals(expected, ZcashSdk.keyPools(TEST_SAPLING_EFVK, ZcashNetwork.MAIN))
    }

    @Test
    fun keyPools_receiverAddressAndGarbage_areEmpty() {
        assertEquals(PoolSet.NONE, ZcashSdk.keyPools(ECC_TRANSPARENT_RECEIVER, ZcashNetwork.MAIN))
        assertEquals(PoolSet.NONE, ZcashSdk.keyPools("not a key", ZcashNetwork.MAIN))
    }

    @Test
    fun isValidKey_phraseAndUnifiedFullViewingKey_areTrue() {
        assertTrue(ZcashSdk.isValidKey(TEST_PHRASE, ZcashNetwork.MAIN))
        assertTrue(ZcashSdk.isValidKey(TEST_UFVK, ZcashNetwork.MAIN))
    }

    @Test
    fun isValidKey_receiverAddressAndGarbage_areFalse() {
        assertFalse(ZcashSdk.isValidKey(ECC_TRANSPARENT_RECEIVER, ZcashNetwork.MAIN))
        assertFalse(ZcashSdk.isValidKey("not a key", ZcashNetwork.MAIN))
    }

    @Test
    fun isSpendingKey_importedTransparentExtendedKey_isTrue() {
        assertTrue(ZcashSdk.isSpendingKey(TEST_XPRV, ZcashNetwork.MAIN))
    }

    @Test
    fun isSpendingKey_importedSaplingExtendedSpendingKey_isTrue() {
        assertTrue(ZcashSdk.isSpendingKey(TEST_SAPLING_ESK, ZcashNetwork.MAIN))
    }

    @Test
    fun isSpendingKey_viewingKeys_areFalse() {
        assertFalse(ZcashSdk.isSpendingKey(TEST_XPUB, ZcashNetwork.MAIN))
        assertFalse(ZcashSdk.isSpendingKey(TEST_SAPLING_EFVK, ZcashNetwork.MAIN))
    }

    @Test
    fun isSpendingKey_phraseAndUnifiedFullViewingKey_areFalse() {
        // A phrase spends too, but through restoreAccount/deriveSpendingKey — not this predicate.
        assertFalse(ZcashSdk.isSpendingKey(TEST_PHRASE, ZcashNetwork.MAIN))
        assertFalse(ZcashSdk.isSpendingKey(TEST_UFVK, ZcashNetwork.MAIN))
    }

    @Test
    fun importSpendingKey_spendingKeys_areDeterministicAndDistinctPerPool() {
        val transparent = ZcashSdk.importSpendingKey(TEST_XPRV, ZcashNetwork.MAIN)
        val sapling = ZcashSdk.importSpendingKey(TEST_SAPLING_ESK, ZcashNetwork.MAIN)

        assertTrue(transparent.isNotEmpty())
        assertTrue(sapling.isNotEmpty())
        assertFalse(transparent.contentEquals(sapling))
        assertContentEquals(transparent, ZcashSdk.importSpendingKey(TEST_XPRV, ZcashNetwork.MAIN))
    }

    @Test
    fun importSpendingKey_everythingIsSpendingKeyRejects_failsNamingWhyItCannotSpend() {
        for ((key, reason) in listOf(
            TEST_XPUB to "viewing key",
            TEST_SAPLING_EFVK to "viewing key",
            TEST_UFVK to "viewing key",
            TEST_PHRASE to "restoreAccount",
            TEST_FOREIGN_SAPLING_ESK to "another network",
            "not a key" to "not a recognized",
        )) {
            assertFalse(ZcashSdk.isSpendingKey(key, ZcashNetwork.MAIN), key)
            val error = assertFailsWith<ZcashException>(key) {
                ZcashSdk.importSpendingKey(key, ZcashNetwork.MAIN)
            }
            assertTrue(error.message?.contains(reason) == true, "$key: ${error.message}")
        }
    }

    @Test
    fun deriveAddressesFromKey_phrase_withoutOpeningAWallet_matchesTheRestoredAccountUnifiedAddress() =
        withWallet { wallet ->
            val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)
            val expected = wallet.addresses(id)

            // A phrase carries all three pools, so each of them gets its own address.
            val actual = ZcashSdk.deriveAddressesFromKey(TEST_PHRASE, ZcashNetwork.MAIN)
            assertEquals(expected.unified, actual.unified)
            assertEquals(expected.transparent, actual.transparent)
            assertEquals(expected.sapling, actual.sapling)
            assertEquals(expected.orchard, actual.orchard)
        }

    @Test
    fun deriveAddressesFromKey_importedTransparentExtendedKey_matchesThePhraseAccountTransparentAddress() =
        withWallet { wallet ->
            // restoreAccount must accept the key; its own addresses() cannot be read back for a
            // transparent-only account (pre-existing gap, unrelated to this phase — see report).
            wallet.restoreAccount(name = "xprv", key = TEST_XPRV, birthHeight = BIRTH_HEIGHT)

            assertEquals(
                ZcashSdk.deriveAddresses(TEST_PHRASE, ZcashNetwork.MAIN).transparent,
                ZcashSdk.deriveAddressesFromKey(TEST_XPRV, ZcashNetwork.MAIN).transparent,
            )
        }

    @Test
    fun deriveAddressesFromKey_invalidKey_failsWithAZcashException() = runBlocking {
        assertFailsWith<ZcashException> {
            ZcashSdk.deriveAddressesFromKey("not a key", ZcashNetwork.MAIN)
        }
        Unit
    }

    @Test
    fun deriveSaplingViewingKey_publishedTestVector_derivesTheExpectedEfvk() = runBlocking {
        assertEquals(
            TEST_SAPLING_EFVK,
            ZcashSdk.deriveSaplingViewingKey(TEST_SAPLING_ESK, ZcashNetwork.MAIN),
        )
    }

    @Test
    fun deriveSaplingViewingKey_derivedKey_yieldsTheSameSaplingAddressAsTheSpendingKey() = runBlocking {
        val viewingKey = assertNotNull(ZcashSdk.deriveSaplingViewingKey(TEST_SAPLING_ESK, ZcashNetwork.MAIN))

        val fromSpendingKey = ZcashSdk.deriveAddressesFromKey(TEST_SAPLING_ESK, ZcashNetwork.MAIN)
        val fromViewingKey = ZcashSdk.deriveAddressesFromKey(viewingKey, ZcashNetwork.MAIN)

        assertEquals(fromSpendingKey.sapling, fromViewingKey.sapling)
    }

    @Test
    fun deriveSaplingViewingKey_blankOrViewingKeyInput_isNull() = runBlocking {
        assertNull(ZcashSdk.deriveSaplingViewingKey("", ZcashNetwork.MAIN))
        assertNull(ZcashSdk.deriveSaplingViewingKey(TEST_SAPLING_EFVK, ZcashNetwork.MAIN))
    }

    @Test
    fun addressKind_validAddresses_areClassifiedWithoutAWalletOrACoroutine() {
        assertEquals(
            ZcashAddressKind.TRANSPARENT,
            ZcashSdk.addressKind(ECC_TRANSPARENT_RECEIVER, ZcashNetwork.MAIN),
        )
        assertEquals(
            ZcashAddressKind.SAPLING,
            ZcashSdk.addressKind(ECC_SAPLING_RECEIVER, ZcashNetwork.MAIN),
        )
        assertEquals(ZcashAddressKind.TEX, ZcashSdk.addressKind(ECC_TEX_RECEIVER, ZcashNetwork.MAIN))
    }

    @Test
    fun addressKind_unifiedAddress_isUnifiedWhateverReceiversItHolds() = runBlocking {
        val unified = assertNotNull(ZcashSdk.deriveAddresses(TEST_PHRASE, ZcashNetwork.MAIN).unified)

        assertEquals(ZcashAddressKind.UNIFIED, ZcashSdk.addressKind(unified, ZcashNetwork.MAIN))
    }

    @Test
    fun addressKind_brokenChecksum_isNotAnAddress() {
        listOf(ECC_TRANSPARENT_RECEIVER, ECC_SAPLING_RECEIVER, ECC_TEX_RECEIVER).forEach { address ->
            val corrupted = address.dropLast(1) + if (address.last() == 'q') 'p' else 'q'

            assertNull(ZcashSdk.addressKind(corrupted, ZcashNetwork.MAIN), address)
        }
    }

    @Test
    fun addressKind_addressOfAnotherNetwork_isNotAnAddress() {
        assertNull(ZcashSdk.addressKind(ECC_TRANSPARENT_RECEIVER, ZcashNetwork.TEST))
        assertNull(ZcashSdk.addressKind(ECC_SAPLING_RECEIVER, ZcashNetwork.TEST))
    }

    @Test
    fun addressKind_textThatIsNotAnAddress_isNotAnAddress() {
        assertNull(ZcashSdk.addressKind("", ZcashNetwork.MAIN))
        assertNull(ZcashSdk.addressKind(TEST_PHRASE, ZcashNetwork.MAIN))
        assertNull(ZcashSdk.addressKind(TEST_UFVK, ZcashNetwork.MAIN))
    }

    @Test
    fun transactionId_bytesThatAreNotATransaction_failsWithAZcashException() = runBlocking {
        assertFailsWith<ZcashException> { ZcashSdk.transactionId(ByteArray(32)) }
        Unit
    }

    @Test
    fun addressReceivers_blankAddress_isRejectedBeforeTheNativeCall() {
        assertFailsWith<IllegalArgumentException> { ZcashSdk.addressReceivers(" ", ZcashNetwork.MAIN) }
    }

    @Test
    fun addressReceivers_unifiedAddressWithATransparentReceiver_reportsTrue() {
        assertTrue(ZcashSdk.addressReceivers(ECC_FULL_UA, ZcashNetwork.MAIN).hasTransparent)
    }

    @Test
    fun addressReceivers_plainTransparentAddress_failsWithAZcashExceptionRatherThanFalse() {
        assertFailsWith<ZcashException> {
            ZcashSdk.addressReceivers(ECC_TRANSPARENT_RECEIVER, ZcashNetwork.MAIN)
        }
    }

    @Test
    fun addressReceivers_unifiedAddressOfAnotherNetwork_failsWithAZcashExceptionRatherThanFalse() {
        assertFailsWith<ZcashException> { ZcashSdk.addressReceivers(ECC_FULL_UA, ZcashNetwork.TEST) }
    }

    @Test
    fun applyTransparentSignatures_mismatchedIndicesAndSigsLengths_isRejectedBeforeTheNativeCall() =
        withWallet { wallet ->
            assertFailsWith<IllegalArgumentException> {
                wallet.applyTransparentSignatures(
                    PreparedTransaction(ByteArray(0)),
                    indices = intArrayOf(0, 1),
                    sigs = arrayOf(byteArrayOf(1)),
                )
            }
        }

    @Test
    fun applyTransparentSignatures_negativeIndex_isRejectedBeforeTheNativeCall() = withWallet { wallet ->
        assertFailsWith<IllegalArgumentException> {
            wallet.applyTransparentSignatures(
                PreparedTransaction(ByteArray(0)),
                indices = intArrayOf(-1),
                sigs = arrayOf(byteArrayOf(1)),
            )
        }
    }

    @Test
    fun applyTransparentSignatures_duplicateIndex_isRejectedBeforeTheNativeCall() = withWallet { wallet ->
        assertFailsWith<IllegalArgumentException> {
            wallet.applyTransparentSignatures(
                PreparedTransaction(ByteArray(0)),
                indices = intArrayOf(0, 0),
                sigs = arrayOf(byteArrayOf(1), byteArrayOf(2)),
            )
        }
    }

    @Test
    fun applyTransparentSignatures_emptySignature_isRejectedBeforeTheNativeCall() = withWallet { wallet ->
        assertFailsWith<IllegalArgumentException> {
            wallet.applyTransparentSignatures(
                PreparedTransaction(ByteArray(0)),
                indices = intArrayOf(0),
                sigs = arrayOf(ByteArray(0)),
            )
        }
    }

    @Test
    fun applyTransparentSignatures_nonDerSignature_isRejectedByTheNativeSigner() = withWallet { wallet ->
        val error = assertFailsWith<ZcashException> {
            wallet.applyTransparentSignatures(
                PreparedTransaction(TRANSPARENT_SIGNING_FIXTURE_HEX.hexToBytes()),
                indices = intArrayOf(0),
                sigs = arrayOf(byteArrayOf(0xDE.toByte(), 0xAD.toByte(), 0xBE.toByte(), 0xEF.toByte())),
            )
        }

        assertTrue(
            error.message.orEmpty().contains("is not valid DER"),
            "expected the native signer to reject the blob, got: ${error.message}",
        )
    }

    @Test
    fun restoreAccount_ledgerDeviceUfvk_isAWatchAccountShowingTheDevicesOrchardAddress() = withWallet { wallet ->
        val id = wallet.restoreAccount(
            name = "ledger",
            key = DEVICE_UFVK_ACCOUNT_0,
            birthHeight = BIRTH_HEIGHT,
            pools = PoolSet.of(Pool.TRANSPARENT, Pool.ORCHARD),
        )

        assertEquals(DEVICE_UFVK_ACCOUNT_0, wallet.viewingKey(id))
        val addresses = wallet.addresses(id)
        assertEquals(DEVICE_ORCHARD_ADDRESS_ACCOUNT_0, addresses.orchard)
        assertNull(addresses.sapling)
        assertEquals(0, addresses.diversifierIndex)
    }

    @Test
    fun transparentAddressIndex_ledgerAccountAddresses_areTheirDerivationIndices() = withWallet { wallet ->
        val id = wallet.restoreAccount(
            name = "ledger",
            key = DEVICE_UFVK_ACCOUNT_0,
            birthHeight = BIRTH_HEIGHT,
            pools = PoolSet.of(Pool.TRANSPARENT, Pool.ORCHARD),
        )
        val next = assertNotNull(wallet.nextTransparentAddress(id))

        assertEquals(0, wallet.transparentAddressIndex(id, DEVICE_TRANSPARENT_ADDRESS_ACCOUNT_0))
        assertEquals(1, wallet.transparentAddressIndex(id, next))
    }

    @Test
    fun transparentAddressIndex_addressOfAnotherWallet_isNull() = withWallet { wallet ->
        val id = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

        assertNull(wallet.transparentAddressIndex(id, DEVICE_TRANSPARENT_ADDRESS_ACCOUNT_0))
    }

    @Test
    fun deriveAddressesFromViewingKey_ledgerUfvk_unifiedIsTheAddressTheDeviceReports() = runBlocking {
        assertEquals(
            DEVICE_ORCHARD_ADDRESS_ACCOUNT_0,
            ZcashSdk.deriveAddressesFromViewingKey(DEVICE_UFVK_ACCOUNT_0, ZcashNetwork.MAIN).unified,
        )
    }

    @Test
    fun orchardOnlyAddress_ledgerAccountFullAddress_isTheAddressTheDeviceReports() {
        assertEquals(
            DEVICE_ORCHARD_ADDRESS_ACCOUNT_0,
            ZcashSdk.orchardOnlyAddress(DEVICE_FULL_UA_ACCOUNT_0, ZcashNetwork.MAIN),
        )
    }

    @Test
    fun orchardOnlyAddress_transparentOrSaplingAddress_isNull() {
        assertNull(ZcashSdk.orchardOnlyAddress(ECC_TRANSPARENT_RECEIVER, ZcashNetwork.MAIN))
        assertNull(ZcashSdk.orchardOnlyAddress(ECC_SAPLING_RECEIVER, ZcashNetwork.MAIN))
    }

    @Test
    fun isSaplingClosed_matchesNu8Boundaries() {
        assertFalse(ZcashSdk.isSaplingClosed(3_684_999, ZcashNetwork.MAIN))
        assertTrue(ZcashSdk.isSaplingClosed(3_685_000, ZcashNetwork.MAIN))
        assertFalse(ZcashSdk.isSaplingClosed(4_725_999, ZcashNetwork.TEST))
        assertTrue(ZcashSdk.isSaplingClosed(4_726_000, ZcashNetwork.TEST))
        assertFalse(ZcashSdk.isSaplingClosed(5_000_000, ZcashNetwork.REGTEST))
    }

    @Test
    fun addressKind_handlesZip273Zip316ExpiryAndWhitespace() = runBlocking {
        val unified = assertNotNull(ZcashSdk.deriveAddresses(TEST_PHRASE, ZcashNetwork.MAIN).unified)

        assertEquals(ZcashAddressKind.POST_QUANTUM, ZcashSdk.addressKind(PQ_ONLY_UA, ZcashNetwork.MAIN))
        assertNull(ZcashSdk.addressKind(PQ_ONLY_UA, ZcashNetwork.TEST))
        assertEquals(ZcashAddressKind.UNIFIED, ZcashSdk.addressKind(COMBINED_ORCHARD_PQ_UA, ZcashNetwork.MAIN))
        assertNull(ZcashSdk.addressKind(EXPIRING_HEIGHT_UA, ZcashNetwork.MAIN))
        assertNull(ZcashSdk.addressKind(EXPIRING_TIME_UA, ZcashNetwork.MAIN))
        assertNull(ZcashSdk.addressKind(TRANSPARENT_ONLY_R2_UA, ZcashNetwork.MAIN))
        assertEquals(ZcashAddressKind.UNIFIED, ZcashSdk.addressKind("  $unified\n", ZcashNetwork.MAIN))
    }

    @Test
    fun addressReceivers_reportsAllPoolFlagsAndTrimsWhitespace() {
        assertEquals(
            AddressReceivers(hasTransparent = true, hasSapling = true, hasOrchard = true),
            ZcashSdk.addressReceivers(ECC_FULL_UA, ZcashNetwork.MAIN),
        )
        assertEquals(
            AddressReceivers(hasTransparent = true, hasSapling = true, hasOrchard = true),
            ZcashSdk.addressReceivers("  $ECC_FULL_UA\n", ZcashNetwork.MAIN),
        )
        assertEquals(
            AddressReceivers(hasTransparent = false, hasSapling = false, hasOrchard = true),
            ZcashSdk.addressReceivers(COMBINED_ORCHARD_PQ_UA, ZcashNetwork.MAIN),
        )
        assertEquals(
            AddressReceivers(hasTransparent = false, hasSapling = false, hasOrchard = false),
            ZcashSdk.addressReceivers(PQ_ONLY_UA, ZcashNetwork.MAIN),
        )
        for (rejected in listOf(TRANSPARENT_ONLY_R2_UA, EXPIRING_HEIGHT_UA, EXPIRING_TIME_UA)) {
            assertFailsWith<ZcashException> { ZcashSdk.addressReceivers(rejected, ZcashNetwork.MAIN) }
            assertNull(ZcashSdk.orchardOnlyAddress(rejected, ZcashNetwork.MAIN))
            assertNull(ZcashSdk.saplingOnlyAddress(rejected, ZcashNetwork.MAIN))
        }
    }

    @Test
    fun saplingOnlyAddress_extractsSaplingAndTrimsWhitespace() {
        assertEquals(ECC_SAPLING_RECEIVER, ZcashSdk.saplingOnlyAddress(ECC_FULL_UA, ZcashNetwork.MAIN))
        assertEquals(ECC_SAPLING_RECEIVER, ZcashSdk.saplingOnlyAddress("  $ECC_FULL_UA\n", ZcashNetwork.MAIN))
        assertNull(ZcashSdk.saplingOnlyAddress(ECC_TRANSPARENT_RECEIVER, ZcashNetwork.MAIN))
        assertNull(ZcashSdk.saplingOnlyAddress(ECC_SAPLING_RECEIVER, ZcashNetwork.MAIN))
        assertNull(ZcashSdk.saplingOnlyAddress(COMBINED_ORCHARD_PQ_UA, ZcashNetwork.MAIN))
        assertNull(ZcashSdk.saplingOnlyAddress(ECC_FULL_UA, ZcashNetwork.TEST))
    }

    @Test
    fun transparentAddressOfTex_texAddresses_areTheirP2pkhAddresses() {
        // ZIP-320, and the `tex` test of zcash_address `encoding.rs`.
        assertEquals(
            "t1VmmGiyjVNeCjxDZzg7vZmd99WyzVby9yC",
            ZcashSdk.transparentAddressOfTex("tex1s2rt77ggv6q989lr49rkgzmh5slsksa9khdgte", ZcashNetwork.MAIN),
        )
        assertEquals(ECC_TRANSPARENT_RECEIVER, ZcashSdk.transparentAddressOfTex(ECC_TEX_RECEIVER, ZcashNetwork.MAIN))
    }

    @Test
    fun transparentAddressOfTex_otherAddressesOrNetwork_isNull() {
        assertNull(ZcashSdk.transparentAddressOfTex(ECC_TRANSPARENT_RECEIVER, ZcashNetwork.MAIN))
        assertNull(ZcashSdk.transparentAddressOfTex(ECC_SAPLING_RECEIVER, ZcashNetwork.MAIN))
        assertNull(ZcashSdk.transparentAddressOfTex(DEVICE_ORCHARD_ADDRESS_ACCOUNT_0, ZcashNetwork.MAIN))
        assertNull(ZcashSdk.transparentAddressOfTex(ECC_TEX_RECEIVER, ZcashNetwork.TEST))
    }

    @Test
    fun viewingKey_speculosPhraseRestrictedToTransparentAndOrchard_isTheDevicesUfvk() = withWallet { wallet ->
        val id = wallet.restoreAccount(
            name = "speculos",
            key = SPECULOS_PHRASE,
            birthHeight = BIRTH_HEIGHT,
            pools = PoolSet.of(Pool.TRANSPARENT, Pool.ORCHARD),
        )

        assertEquals(DEVICE_UFVK_ACCOUNT_0, wallet.viewingKey(id))
    }

    @Test
    fun externalSigningView_transparentFixture_reportsFullBip44Paths() = withWallet { wallet ->
        val view = wallet.externalSigningView(
            PreparedTransaction(TRANSPARENT_SIGNING_FIXTURE_HEX.hexToBytes()),
            accountIndex = 2,
        )

        assertEquals(133, view.coinType)
        val account = listOf(44 + HARDENED, 133 + HARDENED, 2 + HARDENED)
        assertEquals(account + listOf(0L, 0L), view.transparentInputs.single().derivation.path)
        assertNull(view.transparentOutputs[0].derivation)
        assertEquals(account + listOf(1L, 3L), assertNotNull(view.transparentOutputs[1].derivation).path)
        assertNull(view.orchard)
        assertNull(view.ironwood)
    }

    @Test
    fun externalSigningView_negativeAccountIndex_isRejectedBeforeTheNativeCall() = withWallet { wallet ->
        assertFailsWith<IllegalArgumentException> {
            wallet.externalSigningView(PreparedTransaction(ByteArray(0)), accountIndex = -1)
        }
    }

    @Test
    fun proveForExternalSigner_transparentFixture_needsNoKeyAndLeavesTheViewUnchanged() = withWallet { wallet ->
        val fixture = PreparedTransaction(TRANSPARENT_SIGNING_FIXTURE_HEX.hexToBytes())

        val proved = wallet.proveForExternalSigner(fixture)

        assertEquals(wallet.externalSigningView(fixture, 0), wallet.externalSigningView(proved, 0))
    }

    @Test
    fun applyExternalSignatures_orchardSignatureForATransparentOnlyPackage_isRejectedNatively() =
        withWallet { wallet ->
            val error = assertFailsWith<ZcashException> {
                wallet.applyExternalSignatures(
                    PreparedTransaction(TRANSPARENT_SIGNING_FIXTURE_HEX.hexToBytes()),
                    ExternalSignatures(
                        orchard = mapOf(0 to ByteArray(64)),
                        ironwood = emptyMap(),
                        transparent = emptyMap(),
                    ),
                )
            }

            assertTrue(
                error.message.orEmpty().contains("Orchard action index 0 is out of range"),
                "unexpected error: ${error.message}",
            )
        }

    @Test
    fun applyExternalSignatures_transparentSignatureWithoutSighashType_isRejectedNatively() =
        withWallet { wallet ->
            val error = assertFailsWith<ZcashException> {
                wallet.applyExternalSignatures(
                    PreparedTransaction(TRANSPARENT_SIGNING_FIXTURE_HEX.hexToBytes()),
                    ExternalSignatures(
                        orchard = emptyMap(),
                        ironwood = emptyMap(),
                        transparent = mapOf(0 to byteArrayOf(0x30, 0x02)),
                    ),
                )
            }

            assertTrue(error.message.orEmpty().contains("SIGHASH_ALL"), "unexpected error: ${error.message}")
        }

    @Test
    fun applyExternalSignatures_shortIronwoodSignature_isRejectedBeforeTheNativeCall() = withWallet { wallet ->
        assertFailsWith<IllegalArgumentException> {
            wallet.applyExternalSignatures(
                PreparedTransaction(ByteArray(0)),
                ExternalSignatures(orchard = emptyMap(), ironwood = mapOf(0 to ByteArray(63)), transparent = emptyMap()),
            )
        }
    }

    @Test
    fun transparentSigningRequest_fixtureInput_reportsThePrevTxidInDisplayOrder() = withWallet { wallet ->
        val request = wallet.transparentSigningRequest(
            PreparedTransaction(TRANSPARENT_SIGNING_FIXTURE_HEX.hexToBytes()),
        )

        assertEquals(
            "201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201",
            request.inputs.single().prevTxid,
            "hardware signers expect the txid in display order, not the PCZT's internal order",
        )
    }

    @Test
    fun transparentSigningRequest_walletNetwork_setsTheFallbackChangeAddressPrefix() = withTempDir { directory ->
        val fixture = PreparedTransaction(TRANSPARENT_SIGNING_FIXTURE_HEX.hexToBytes())
        val mainWallet = openWallet(directory.resolve("main.db").absolutePathString())
        val testWallet = openWallet(
            directory.resolve("test.db").absolutePathString(),
            network = ZcashNetwork.TEST,
        )
        try {
            val mainChange = mainWallet.transparentSigningRequest(fixture).outputs[1]
            val testChange = testWallet.transparentSigningRequest(fixture).outputs[1]

            assertTrue(mainChange.address.startsWith("t1"), mainChange.address)
            assertTrue(testChange.address.startsWith("tm"), testChange.address)
            assertNotEquals(mainChange.address, testChange.address)
        } finally {
            mainWallet.close()
            testWallet.close()
        }
    }

    @Test
    fun restoreAccount_eccVectorPhrase_derivesTheSameReceiversAsTheEccSdk() = withWallet { wallet ->
        val account = wallet.restoreAccount(name = "ecc", key = ECC_PHRASE, birthHeight = BIRTH_HEIGHT)
        val addresses = wallet.addresses(account)

        assertEquals(ECC_TRANSPARENT_RECEIVER, addresses.transparent)
        assertEquals(ECC_SAPLING_RECEIVER, addresses.sapling)
    }

    @Test
    fun restoreAccount_bip39Passphrase_derivesDifferentAddressesThanWithoutOne() = withWallet { wallet ->
        val plain = wallet.restoreAccount(name = "plain", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)
        val peppered = wallet.restoreAccount(
            name = "peppered",
            key = TEST_PHRASE,
            birthHeight = BIRTH_HEIGHT,
            passphrase = TEST_PASSPHRASE,
        )

        assertNotEquals(wallet.addresses(plain).unified, wallet.addresses(peppered).unified)
        assertNotEquals(wallet.addresses(plain).sapling, wallet.addresses(peppered).sapling)
        assertEquals(TEST_PHRASE_PASSPHRASE_TRANSPARENT, wallet.addresses(peppered).transparent)
    }

    @Test
    fun generateSeedPhrase_freshPhrase_differsEachTimeAndRestoresAnAccount() = withWallet { wallet ->
        val phrase = ZcashSdk.generateSeedPhrase()
        assertNotEquals(phrase, ZcashSdk.generateSeedPhrase())

        val id = wallet.restoreAccount(name = "generated", key = phrase, birthHeight = BIRTH_HEIGHT)

        assertEquals(id, wallet.accounts().single().id)
    }

    @Test
    fun close_calledTwice_isIdempotent() = withWallet { wallet ->
        wallet.close()
        wallet.close()

        assertFailsWith<ZcashException> { wallet.accounts() }
    }

    @Test
    fun open_withDbKey_writesAFileWithoutThePlaintextSqliteHeader() = withTempDir { directory ->
        val dbFile = writeEncryptedDatabase(directory)

        val header = Files.newInputStream(dbFile).use { it.readNBytes(SQLITE_MAGIC.size) }

        assertFalse(header.contentEquals(SQLITE_MAGIC))
    }

    @Test
    fun open_encryptedDatabaseWithoutTheKey_fails() = withTempDir { directory ->
        val dbFile = writeEncryptedDatabase(directory)

        assertFailsWith<ZcashException> { openWallet(dbFile.absolutePathString()) }
    }

    @Test
    fun reserveForBroadcast_permissiveForeignTransaction_reservesNothingAndSucceeds() =
        withWallet { wallet ->
            val account =
                wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

            wallet.reserveForBroadcast(
                account,
                FOREIGN_TRANSACTION_HEX.hexToBytes(),
                requireOwnInputs = false,
            )
        }

    @Test
    fun rememberSentAddresses_unifiedAddress_succeeds() = withWallet { wallet ->
        val account = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)
        val address = assertNotNull(wallet.addresses(account).unified)

        wallet.rememberSentAddresses(account, FOREIGN_TRANSACTION_HEX.hexToBytes(), listOf(address))
    }

    @Test
    fun rememberSentAddresses_blankAddress_isRejectedBeforeTheNativeCall() = withWallet { wallet ->
        val account = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

        assertFailsWith<IllegalArgumentException> {
            wallet.rememberSentAddresses(account, FOREIGN_TRANSACTION_HEX.hexToBytes(), listOf(" "))
        }
    }

    @Test
    fun rememberSentAddresses_invalidAddress_fails() = withWallet { wallet ->
        val account = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

        assertFailsWith<ZcashException> {
            wallet.rememberSentAddresses(account, FOREIGN_TRANSACTION_HEX.hexToBytes(), listOf("not-an-address"))
        }
    }

    @Test
    fun reserveForBroadcast_foreignTransactionByDefault_isRejected() = withWallet { wallet ->
        val account =
            wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

        val failure = assertFailsWith<ZcashException> {
            wallet.reserveForBroadcast(account, FOREIGN_TRANSACTION_HEX.hexToBytes())
        }

        assertTrue(
            failure.message.orEmpty().contains("does not spend an input owned"),
            failure.message,
        )
    }

    /**
     * Zebra assembles its client without dialing, so the reservation is the first thing that
     * runs and the only thing that can stop the call before the network does.
     */
    @Test
    fun broadcast_permissiveForeignTransaction_reachesTheNetwork() =
        withWallet(ServerType.ZEBRA) { wallet ->
            val account =
                wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

            val failure = assertFailsWith<ZcashException> {
                wallet.broadcast(
                    account,
                    FOREIGN_TRANSACTION_HEX.hexToBytes(),
                    BIRTH_HEIGHT,
                    requireOwnInputs = false,
                )
            }

            // The wording of a refused connection is not portable; the refusal it must NOT be is.
            assertFalse(
                failure.message.orEmpty().contains("does not spend an input owned"),
                failure.message,
            )
        }

    @Test
    fun broadcast_foreignTransactionByDefault_neverReachesTheNetwork() =
        withWallet(ServerType.ZEBRA) { wallet ->
            val account =
                wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

            val failure = assertFailsWith<ZcashException> {
                wallet.broadcast(account, FOREIGN_TRANSACTION_HEX.hexToBytes(), BIRTH_HEIGHT)
            }

            assertTrue(
                failure.message.orEmpty().contains("does not spend an input owned"),
                failure.message,
            )
        }

    @Test
    fun broadcast_packageEmptyOrWithoutHeight_isRejectedBeforeTheNativeCall() = withWallet { wallet ->
        val empty = PreparedTransaction(ByteArray(0))
        val fixture = PreparedTransaction(TRANSPARENT_SIGNING_FIXTURE_HEX.hexToBytes())

        assertFailsWith<IllegalArgumentException> { wallet.broadcast(0, empty, BIRTH_HEIGHT) }
        assertFailsWith<IllegalArgumentException> { wallet.broadcast(0, fixture, 0) }
        assertFailsWith<IllegalArgumentException> { wallet.reserveForBroadcast(0, empty) }
    }

    // An unlinked or mismatched entry would throw UnsatisfiedLinkError, which is not a ZcashException.
    @Test
    fun broadcast_unsignedPackageWithSummary_isRefusedByTheNativeSide() = withWallet { wallet ->
        val account = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)
        val unsigned = PreparedTransaction(TRANSPARENT_SIGNING_FIXTURE_HEX.hexToBytes())
        val summary = SendSummary(listOf(TEX_ADDRESS), 20_000)

        assertFailsWith<ZcashException> { wallet.reserveForBroadcast(account, unsigned, summary) }
        assertFailsWith<ZcashException> { wallet.broadcast(account, unsigned, BIRTH_HEIGHT, summary) }
    }

    @Test
    fun transactionPlan_legacyPackage_isOneStep() = withWallet { wallet ->
        val plan = wallet.plan(PreparedTransaction(TRANSPARENT_SIGNING_FIXTURE_HEX.hexToBytes()))

        assertEquals(1, plan.steps)
    }

    @Test
    fun prepare_texFromShieldedPoolsForADevice_isTheTypedTexRefusal() =
        LoopbackZebra().use { zebra ->
            withWallet(ServerType.ZEBRA, zebra.url) { wallet ->
                val account =
                    wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)

                val refusal = assertFailsWith<ZcashException> {
                    wallet.prepare(
                        account,
                        listOf(Recipient(TEX_ADDRESS, 20_000)),
                        PaymentOptions(hardwareSigning = true),
                    )
                }

                assertEquals(TexRefusal.SOFTWARE_SIGNING, refusal.texRefusal)
            }
        }

    @Test
    fun discoverTransparentAddresses_withAnExplicitConcurrency_probesThatManyAtOnce() {
        val zebra = LoopbackZebra()
        try {
            withWallet(ServerType.ZEBRA, zebra.url) { wallet ->
                val account = wallet.restoreAccount(
                    name = "vector",
                    key = TEST_PHRASE,
                    birthHeight = BIRTH_HEIGHT,
                )

                wallet.discoverTransparentAddresses(account, gapLimit = 8, concurrency = 3)

                assertEquals(3, zebra.peak)
            }
        } finally {
            zebra.close()
        }
    }

    @Test
    fun discoverTransparentAddresses_withTheConcurrencyOmitted_usesTheSdkDefault() {
        val zebra = LoopbackZebra()
        try {
            withWallet(ServerType.ZEBRA, zebra.url) { wallet ->
                val account = wallet.restoreAccount(
                    name = "vector",
                    key = TEST_PHRASE,
                    birthHeight = BIRTH_HEIGHT,
                )

                wallet.discoverTransparentAddresses(account, gapLimit = 8)

                assertEquals(8, zebra.peak)
            }
        } finally {
            zebra.close()
        }
    }

    /** `z_gettreestate` is left unanswered, so the pass fails right after crossing into native. */
    @Test
    fun sync_explicitBlockDownload_reachesTheNativeSynchronize() =
        LoopbackZebra().use { zebra ->
            withWallet(ServerType.ZEBRA, zebra.url) { wallet ->
                val account = wallet.restoreAccount(
                    name = "vector",
                    key = TEST_PHRASE,
                    birthHeight = BIRTH_HEIGHT,
                )

                val states =
                    wallet.sync(listOf(account), blockDownload = BlockDownload(2, 8)).toList()

                assertIs<SyncState.Failed>(states.last())
                assertTrue("z_gettreestate" in zebra.methods, zebra.methods.toString())
            }
        }

    @Test
    fun setServer_fromAnUnreachableServerToLoopbackZebra_latestHeightSucceeds() =
        LoopbackZebra().use { zebra ->
            withWallet { wallet ->
                assertFailsWith<ZcashException> { wallet.latestHeight() }

                wallet.setServer(ServerConfig(zebra.url, ServerType.ZEBRA))

                assertEquals(LOOPBACK_TIP, wallet.latestHeight())
            }
        }

    // A Sapling recipient is refused before note selection, so the empty wallet still tells them apart.
    @Test
    fun maxSendable_poolsSelection_reachesThePlan() =
        LoopbackZebra().use { zebra ->
            withWallet(ServerType.ZEBRA, zebra.url) { wallet ->
                val account = wallet.restoreAccount(
                    name = "vector",
                    key = TEST_PHRASE,
                    birthHeight = BIRTH_HEIGHT,
                )
                val options = PaymentOptions(externalPcztSigning = true)

                assertEquals(
                    MaxSendable(amount = 0, fee = 0, limitedBySize = false),
                    wallet.maxSendable(account, ECC_FULL_UA, options = options),
                )
                val refusal = assertFailsWith<ZcashException> {
                    wallet.maxSendable(
                        account,
                        ECC_FULL_UA,
                        options = options,
                        pools = PoolSet.of(Pool.SAPLING),
                    )
                }
                assertEquals(ExternalSigningRefusal.SAPLING, refusal.externalSigningRefusal)
            }
        }

    @Test
    fun prepare_pqOnlyUaWithDeviceSigners_failsWithPostQuantumAddress() =
        LoopbackZebra().use { zebra ->
            withWallet(ServerType.ZEBRA, zebra.url) { wallet ->
                val account = wallet.restoreAccount(
                    name = "vector",
                    key = TEST_PHRASE,
                    birthHeight = BIRTH_HEIGHT,
                )

                for (options in listOf(
                    PaymentOptions(hardwareSigning = true),
                    PaymentOptions(externalPcztSigning = true),
                )) {
                    val prepareError = assertFailsWith<ZcashException> {
                        wallet.prepare(account, listOf(Recipient(PQ_ONLY_UA, 20_000)), options)
                    }
                    val maxError = assertFailsWith<ZcashException> {
                        wallet.maxSendable(account, PQ_ONLY_UA, options = options)
                    }

                    assertTrue(prepareError.postQuantumAddress, prepareError.message)
                    assertTrue(maxError.postQuantumAddress, maxError.message)
                }
            }
        }

    @Test
    fun prepare_pqOnlyUaFromASeedWallet_isNotRefusedAsAPostQuantumAddress() =
        LoopbackZebra().use { zebra ->
            withWallet(ServerType.ZEBRA, zebra.url) { wallet ->
                val account = wallet.restoreAccount(
                    name = "vector",
                    key = TEST_PHRASE,
                    birthHeight = BIRTH_HEIGHT,
                )

                val error = assertFailsWith<ZcashException> {
                    wallet.prepare(account, listOf(Recipient(PQ_ONLY_UA, 20_000)))
                }

                assertFalse(error.postQuantumAddress, error.message)
            }
        }

    @Test
    fun shieldingAmount_emptyAccount_isZeroForBothSourcePoolsAndRefusesOthers() =
        LoopbackZebra().use { zebra ->
            withWallet(ServerType.ZEBRA, zebra.url) { wallet ->
                val account = wallet.restoreAccount(
                    name = "vector",
                    key = TEST_PHRASE,
                    birthHeight = BIRTH_HEIGHT,
                )
                val unified = assertNotNull(wallet.addresses(account).unified)

                val amounts = listOf(Pool.TRANSPARENT, Pool.POST_QUANTUM)
                    .map { wallet.shieldingAmount(account, it, unified) }

                assertEquals(listOf(0L, 0L), amounts)
                assertFailsWith<IllegalArgumentException> {
                    wallet.shieldingAmount(account, Pool.ORCHARD, unified)
                }
            }
        }

    @Test
    fun shieldingAmount_addressesWithoutOrchardAtNu8_areRefusedAsSaplingClosed() =
        withTransparentCoinAtNu8(zatoshi = 100_000) { wallet, account ->
            val addresses = wallet.addresses(account)
            val options = PaymentOptions(confirmations = 0)

            val own = wallet.shieldingAmount(account, Pool.TRANSPARENT, assertNotNull(addresses.unified), options)
            val refused = assertFailsWith<ZcashException> {
                wallet.shieldingAmount(account, Pool.TRANSPARENT, SAPLING_AND_TRANSPARENT_UA, options)
            }

            val bareSapling = assertFailsWith<ZcashException> {
                wallet.shieldingAmount(account, Pool.TRANSPARENT, assertNotNull(addresses.sapling), options)
            }

            assertEquals(100_000, own)
            assertTrue(refused.saplingPoolClosed, refused.message)
            assertTrue(bareSapling.saplingPoolClosed, bareSapling.message)
        }

    @Test
    fun prepare_maxSendableWithAnOpReturn_paysItAllAndCarriesTheText() =
        withTransparentCoinAtNu8(zatoshi = 100_000) { wallet, account ->
            val options = PaymentOptions(confirmations = 0)
            for (address in listOf(ECC_TRANSPARENT_RECEIVER, ECC_TEX_RECEIVER)) {
                val max = wallet.maxSendable(account, address, options = options, opReturn = OP_RETURN_TEXT)

                val recipient = Recipient(address, max.amount, opReturn = OP_RETURN_TEXT)
                val plan = wallet.plan(wallet.prepare(account, listOf(recipient), options))

                assertEquals(96_000, max.amount)
                assertEquals(listOf(max.amount), plan.outputs.map(PlanOutput::amount))
                assertEquals(OP_RETURN_TEXT, plan.opReturn)
                assertEquals(1, plan.steps)
            }
            val refused = assertFailsWith<ZcashException> {
                wallet.prepare(account, listOf(Recipient(ECC_FULL_UA, 1_000, opReturn = OP_RETURN_TEXT)), options)
            }
            assertTrue(refused.opReturnNotAllowed, refused.message)
        }

    /** JNI replaces an unpaired surrogate, so the native side builds another text than the one asked for. */
    @Test
    fun prepare_opReturnThatChangesOnTheWayToTheNative_isRefused() =
        withTransparentCoinAtNu8(zatoshi = 100_000) { wallet, account ->
            val recipient = Recipient(ECC_TRANSPARENT_RECEIVER, 50_000, opReturn = "=:r:\uD800")

            val refused = assertFailsWith<ZcashException> {
                wallet.prepare(account, listOf(recipient), PaymentOptions(confirmations = 0))
            }

            assertTrue("does not carry" in refused.message.orEmpty(), refused.message)
        }

    @Test
    fun prepareAndMaxSendable_opReturnForADeviceOrOver80Bytes_areArgumentErrors() =
        withWallet { wallet ->
            for (options in listOf(
                PaymentOptions(hardwareSigning = true),
                PaymentOptions(externalPcztSigning = true),
            )) {
                assertFailsWith<IllegalArgumentException> {
                    val recipient = Recipient(ECC_TRANSPARENT_RECEIVER, 1_000, opReturn = OP_RETURN_TEXT)
                    wallet.prepare(1, listOf(recipient), options)
                }
                assertFailsWith<IllegalArgumentException> {
                    wallet.maxSendable(1, ECC_TRANSPARENT_RECEIVER, options = options, opReturn = OP_RETURN_TEXT)
                }
            }
            assertFailsWith<IllegalArgumentException> {
                wallet.maxSendable(1, ECC_TRANSPARENT_RECEIVER, opReturn = "x".repeat(81))
            }
        }

    @Test
    fun setServer_malformedUrl_throwsAndKeepsThePreviousServer() =
        LoopbackZebra().use { zebra ->
            withWallet(ServerType.ZEBRA, zebra.url) { wallet ->
                assertFailsWith<ZcashException> { wallet.setServer(ServerConfig("not a url")) }

                assertEquals(LOOPBACK_TIP, wallet.latestHeight())
            }
        }

    @Test
    fun publicLookupConsent_everyMode_isGivenOnlyWhenOn() = withWallet { wallet ->
        assertNull(wallet.publicLookupConsent())

        val agreeable = PrivateLookupMode.entries.filter { mode ->
            wallet.setPrivateLookup(PrivateLookupConfig(mode))
            wallet.publicLookupConsent() != null
        }

        assertEquals(listOf(PrivateLookupMode.ON), agreeable)
    }

    @Test
    fun open_withAPrivateLookup_isUsedFromTheStart() = withTempDir { directory ->
        val wallet = openWallet(
            directory.resolve("wallet.db").absolutePathString(),
            privateLookup = PrivateLookupConfig(PrivateLookupMode.ON),
        )

        assertNotNull(wallet.publicLookupConsent())
        wallet.close()
    }

    @Test
    fun privateLookup_outsideMainnet_isRefused() = withTempDir { directory ->
        val path = directory.resolve("wallet.db").absolutePathString()
        val private = PrivateLookupConfig(PrivateLookupMode.ON)
        assertFailsWith<IllegalArgumentException> {
            openWallet(path, network = ZcashNetwork.TEST, privateLookup = private)
        }
        val wallet = openWallet(path, network = ZcashNetwork.TEST)

        assertFailsWith<IllegalArgumentException> { wallet.setPrivateLookup(private) }

        wallet.setPrivateLookup(PrivateLookupConfig(PrivateLookupMode.OFF))
        wallet.close()
    }

    @Test
    fun setPrivateLookup_malformedUrl_throwsAndKeepsThePreviousSetting() = withWallet { wallet ->
        wallet.setPrivateLookup(PrivateLookupConfig(PrivateLookupMode.ON))
        val consent = assertNotNull(wallet.publicLookupConsent())

        assertFailsWith<ZcashException> {
            wallet.setPrivateLookup(PrivateLookupConfig(PrivateLookupMode.ON, "not a url"))
        }

        assertEquals(consent.setting, wallet.publicLookupConsent()?.setting)
    }

    @Test
    fun isPrivateLookupUrl_onlyHttpsOrThisMachine() {
        val urls = listOf(DEFAULT_PRIVATE_LOOKUP_URL, "http://127.0.0.1:8080", "http://pir.example", "pir.example", "")

        assertEquals(listOf(true, true, false, false, false), urls.map(ZcashSdk::isPrivateLookupUrl))
    }

    @Test
    fun privateLookup_searchServerUnreachable_addressesGoPublicOnlyWithAConsent() =
        LoopbackZebra().use { zebra ->
            withWallet(ServerType.ZEBRA, zebra.url) { wallet ->
                val account = wallet.restoreAccount(
                    name = "vector",
                    key = TEST_PHRASE,
                    birthHeight = BIRTH_HEIGHT,
                )
                val lookups = listOf<suspend (PublicLookupConsent?) -> Unit>(
                    { wallet.discoverTransparentAddresses(account, gapLimit = 1, publicLookup = it) },
                    { wallet.discoverTransparentAddressRange(account, 0, 1, publicLookup = it) },
                )
                val unreachable = PrivateLookupFailure.UNREACHABLE
                for (lookup in lookups) {
                    wallet.setPrivateLookup(PrivateLookupConfig(PrivateLookupMode.ON, UNREACHABLE_URL))
                    val askedBefore = zebra.addressProbes

                    val failure = assertFailsWith<ZcashException> { lookup(null) }

                    assertEquals(unreachable, failure.privateLookupFailure, failure.message)
                    assertEquals(askedBefore, zebra.addressProbes)
                    lookup(wallet.publicLookupConsent())
                    assertTrue(zebra.addressProbes > askedBefore)
                }
            }
        }

    @Test
    fun sync_searchServerUnreachable_goesPublicOnlyWithAConsent() =
        LoopbackZebra().use { zebra ->
            withWallet(ServerType.ZEBRA, zebra.url) { wallet ->
                val account = wallet.restoreAccount(
                    name = "vector",
                    key = TEST_PHRASE,
                    birthHeight = BIRTH_HEIGHT,
                )
                wallet.setPrivateLookup(PrivateLookupConfig(PrivateLookupMode.ON, UNREACHABLE_URL))

                val failed = assertIs<SyncState.Failed>(wallet.sync(listOf(account)).toList().last())

                val failure = assertIs<ZcashException>(failed.error)
                assertEquals(PrivateLookupFailure.UNREACHABLE, failure.privateLookupFailure)
                assertEquals(0, zebra.addressProbes)
                wallet.sync(listOf(account), publicLookup = wallet.publicLookupConsent()).toList()
                assertTrue(zebra.addressProbes > 0)
            }
        }

    @Test
    fun fetchDetailsPublicly_transactionTheWalletDoesNotHave_throwsWithoutARequest() =
        LoopbackZebra().use { zebra ->
            withWallet(ServerType.ZEBRA, zebra.url) { wallet ->
                val account = wallet.restoreAccount(
                    name = "vector",
                    key = TEST_PHRASE,
                    birthHeight = BIRTH_HEIGHT,
                )

                val failure = assertFailsWith<ZcashException> {
                    wallet.fetchDetailsPublicly(account, "ab".repeat(32))
                }

                assertTrue("no longer has" in failure.message.orEmpty(), failure.message)
                assertEquals(emptyList(), zebra.methods)
            }
        }

    @Test
    fun postQuantumHistoryAvailable_noSyncAskedYet_isTrue() =
        LoopbackZebra().use { zebra ->
            withWallet(ServerType.ZEBRA, zebra.url) { wallet ->
                assertTrue(wallet.postQuantumHistoryAvailable())

                wallet.setServer(ServerConfig(zebra.url, ServerType.ZEBRA))

                assertTrue(wallet.postQuantumHistoryAvailable())
            }
        }

    @Test
    fun selectAccount_afterSetServer_keepsTheNewServer() =
        LoopbackZebra().use { zebra ->
            withWallet { wallet ->
                val account = wallet.restoreAccount(
                    name = "vector",
                    key = TEST_PHRASE,
                    birthHeight = BIRTH_HEIGHT,
                )
                wallet.setServer(ServerConfig(zebra.url, ServerType.ZEBRA))

                wallet.selectAccount(account)

                assertEquals(LOOPBACK_TIP, wallet.latestHeight())
            }
        }

    @Test
    fun probeServer_unreachableServer_throwsANetworkFailure() = withTempDir {
        val failure = assertFailsWith<ZcashException> {
            ZcashSdk.probeServer(UNREACHABLE_URL, Transport.DIRECT, rangeBlocks = 10, timeoutMs = 10_000)
        }

        assertEquals(FailureCategory.NETWORK, failure.category, failure.message)
    }

    @Test
    fun probeServer_serverNeverAnswers_failsWithATimeoutByTheDeadline() = withTempDir {
        // Accepted by the kernel backlog and never read: the connection opens, nothing answers.
        ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use { silent ->
            val started = System.nanoTime()

            val failure = assertFailsWith<ZcashException> {
                ZcashSdk.probeServer(
                    "http://127.0.0.1:${silent.localPort}",
                    Transport.DIRECT,
                    rangeBlocks = 10,
                    timeoutMs = 500,
                )
            }

            val elapsedMs = (System.nanoTime() - started) / 1_000_000
            assertEquals(FailureCategory.TIMEOUT, failure.category, failure.message)
            assertTrue(elapsedMs < 5_000, "the probe took $elapsedMs ms")
        }
    }

    @Test
    fun maxRelayTxSize_isTheNativeRelayLimit() {
        assertEquals(320_000, ZcashSdk.MAX_RELAY_TX_SIZE)
    }

    @Test
    fun networkStats_offlineSuite_readsZeros() {
        // No test here ever opens a compact-block stream, so nothing can have broken one.
        assertEquals(NetworkStats(streamBreaks = 0, streamResumed = 0), ZcashSdk.networkStats())
    }

    @Test
    fun parseServerProbe_fullPayload_mapsEveryField() {
        val probe = parseServerProbe(
            """{"chainName":"main","saplingActivationHeight":419200,"consensusBranchId":"c8e71055",""" +
                """"blockHeight":2800000,"estimatedHeight":2800001,"branchIdMatches":true,""" +
                """"infoMs":30,"rangeMs":20,"rangeBlocksReceived":10,"latestHeight":805800}"""
        )

        assertEquals(
            ServerProbe(
                chainName = "main",
                saplingActivationHeight = 419_200,
                consensusBranchId = "c8e71055",
                blockHeight = 2_800_000,
                estimatedHeight = 2_800_001,
                branchIdMatches = true,
                infoMs = 30,
                rangeMs = 20,
                rangeBlocksReceived = 10,
                latestHeight = 805_800,
            ),
            probe,
        )
    }

    private suspend fun writeEncryptedDatabase(directory: Path): Path {
        val dbFile = directory.resolve("wallet.db")
        val wallet = openWallet(dbFile.absolutePathString(), TEST_DB_KEY)
        try {
            wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = BIRTH_HEIGHT)
        } finally {
            wallet.close()
        }
        return dbFile
    }

    private fun bip39Seed(phrase: String, passphrase: String = ""): ByteArray {
        val spec = PBEKeySpec(phrase.toCharArray(), "mnemonic$passphrase".toByteArray(), 2048, 512)
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512").generateSecret(spec).encoded
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun withWallet(
        serverType: ServerType = ServerType.LIGHTWALLETD,
        url: String = UNREACHABLE_URL,
        block: suspend (ZcashWallet) -> Unit,
    ) = withTempDir { directory ->
        val wallet = openWallet(
            directory.resolve("wallet.db").absolutePathString(),
            serverType = serverType,
            url = url,
        )
        try {
            block(wallet)
        } finally {
            wallet.close()
        }
    }

    /** A wallet whose only coin is [zatoshi] on its transparent address, on a chain past NU8. */
    private fun withTransparentCoinAtNu8(zatoshi: Long, block: suspend (ZcashWallet, Int) -> Unit) {
        var chain: (String, String) -> String? = { _, _ -> null }
        LoopbackZebra { method, body -> chain(method, body) }.use { zebra ->
            withWallet(ServerType.ZEBRA, zebra.url) { wallet ->
                val account = wallet.restoreAccount(name = "vector", key = TEST_PHRASE, birthHeight = NU8_TIP - 1)
                chain = chainPaying(assertNotNull(wallet.addresses(account).transparent), zatoshi)
                wallet.sync(listOf(account)).collect()
                block(wallet, account)
            }
        }
    }

    private fun withTempDir(block: suspend (Path) -> Unit) = runBlocking {
        val directory = Files.createTempDirectory("zcash-sdk-test")
        ZcashSdk.initialize(directory.absolutePathString())
        try {
            block(directory)
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    private suspend fun openWallet(
        dbPath: String,
        dbKey: ByteArray? = null,
        serverType: ServerType = ServerType.LIGHTWALLETD,
        network: ZcashNetwork = ZcashNetwork.MAIN,
        url: String = UNREACHABLE_URL,
        privateLookup: PrivateLookupConfig = PrivateLookupConfig(),
    ) = ZcashWallet.open(
        dbPath = dbPath,
        network = network,
        server = ServerConfig(url = url, type = serverType),
        dbKey = dbKey,
        privateLookup = privateLookup,
    )
}
