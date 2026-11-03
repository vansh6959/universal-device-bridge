package app.udb.android

import java.util.concurrent.Executor

/**
 * A value built by an executor rather than by whichever thread happened to need it to exist.
 *
 * The reason this exists at all is a real ANR. The device's TLS material - the bundled Bouncy
 * Castle provider, two X.509 parses and an EC key factory - used to be built inside
 * `UdbRuntime`'s constructor, which `MainActivity.onCreate` calls on the main thread, and a
 * system trace caught that thread still inside `BouncyCastleProvider` setup 5,287 ms into the
 * activity-launch message, past the input-dispatch watchdog, on a process that was cold.
 *
 * The value is produced exactly once. If something needs it before the executor got there, it is
 * built on the calling thread instead of being handed out half-made: the same wait the old code
 * put on every startup, now only on the path that actually asks for it.
 */
class OffMainThread<T : Any>(
    private val executor: Executor,
    private val produce: () -> T,
) {

    /** The thread that built the value, and how long it took. Null and -1 until it is built. */
    @Volatile
    var preparedOn: String? = null
        private set

    @Volatile
    var preparationMillis: Long = -1L
        private set

    private val lock = Any()

    @Volatile
    private var cached: T? = null

    private var preparationAsked = false

    /** Asks [executor] to build the value. Idempotent: only the first call schedules anything. */
    fun prepare() {
        synchronized(lock) {
            if (preparationAsked) return
            preparationAsked = true
        }
        executor.execute { buildOnce() }
    }

    /** The value, built on the calling thread only if the executor has not got there first. */
    val current: T
        get() = cached ?: buildOnce()

    private fun buildOnce(): T = synchronized(lock) {
        cached?.let { return it }
        preparedOn = Thread.currentThread().name
        val startedAt = System.nanoTime()
        val built = produce()
        cached = built
        preparationMillis = (System.nanoTime() - startedAt) / 1_000_000L
        built
    }
}
