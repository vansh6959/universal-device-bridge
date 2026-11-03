package app.udb.android

import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The rule that moved device-material preparation off the constructing thread: work that builds a
 * value must not run on a thread that has to keep answering the system while it does. A real ANR
 * trace caught the main thread inside Bouncy Castle setup, called from the runtime constructor,
 * 5,287 ms into the activity-launch message.
 *
 * These cover the holder. Whether UdbRuntime asks for its material this way cannot be covered
 * here, because building a UdbRuntime needs an Android context: that half is pinned by
 * StartupThreadingTest on a device, and was verified live by the app's own
 * ev=device_material thread=... line.
 */
class OffMainThreadTest {

    private fun workerNamed(name: String): Executor =
        Executors.newSingleThreadExecutor { runnable -> Thread(runnable, name).apply { isDaemon = true } }

    @Test
    fun constructionBuildsNothing() {
        val builds = AtomicInteger()
        OffMainThread(Executor { it.run() }) { builds.incrementAndGet().let { "x" } }
        assertEquals(0, builds.get())
    }

    @Test
    fun prepareBuildsOnTheExecutorThread() {
        val held = OffMainThread(workerNamed("udb-fake-io")) { Thread.currentThread().name }
        held.prepare()
        val deadline = System.currentTimeMillis() + 5_000
        while (held.preparedOn == null && System.currentTimeMillis() < deadline) {
            Thread.sleep(10)
        }
        assertEquals("udb-fake-io", held.preparedOn)
        assertNotEquals("main", held.preparedOn)
    }

    @Test
    fun prepareReturnsWhileTheBuilderIsStillWorking() {
        val started = CountDownLatch(1)
        val hold = CountDownLatch(1)
        val held = OffMainThread(workerNamed("udb-fake-io")) {
            started.countDown()
            hold.await(5, TimeUnit.SECONDS)
            "material"
        }
        held.prepare()
        assertTrue("the executor never started building", started.await(5, TimeUnit.SECONDS))
        // prepare() has returned although the build is still parked inside the producer: the
        // thread that asked for the work is not the thread waiting for it.
        hold.countDown()
        assertEquals("material", held.current)
    }

    @Test
    fun aDroppedTaskStillDeliversOnTheAskingThread() {
        val held = OffMainThread(Executor { }) { "material" }
        held.prepare()
        assertEquals("material", held.current)
        assertEquals(Thread.currentThread().name, held.preparedOn)
    }

    @Test
    fun builtExactlyOnceWhenManyThreadsAsk() {
        val builds = AtomicInteger()
        val gate = CountDownLatch(1)
        val held = OffMainThread(Executor { }) {
            builds.incrementAndGet()
            gate.await(5, TimeUnit.SECONDS)
            "material"
        }
        val threads = (1..4).map { Thread { held.current } }
        threads.forEach { it.start() }
        Thread.sleep(200)
        gate.countDown()
        threads.forEach { it.join(5_000) }
        assertEquals(1, builds.get())
        assertSame(held.current, held.current)
    }

    @Test
    fun prepareSchedulesTheWorkOnlyOnce() {
        val runs = AtomicInteger()
        val held = OffMainThread(Executor { runs.incrementAndGet() }) { "material" }
        held.prepare()
        held.prepare()
        held.prepare()
        assertEquals(1, runs.get())
    }
}
