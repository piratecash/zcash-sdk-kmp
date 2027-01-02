package cash.p.zcash

import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.runBlocking

/** Child JVM of `releaseDatabase_inAFreshProcess_returnsTrueWithoutLoadingTheLibrary`: nothing loaded the library. */
fun main(args: Array<String>) {
    val released = runBlocking { ZcashWallet.releaseDatabase(args.single(), 1.seconds) }
    println("released=$released loaded=${NativeLibrary.isLoaded}")
}
