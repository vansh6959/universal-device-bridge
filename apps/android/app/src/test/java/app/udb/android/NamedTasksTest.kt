package app.udb.android

import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The rule these keep: a session task that stops abnormally must say so.
 *
 * `ExecutorService.submit` puts whatever the body threw into a `Future` that this app never
 * inspects, so the task simply ceases to exist - no log line, no crash, no stack trace. A
 * session left with a reader but no consumer of what the reader received behaves exactly like a
 * device that ignored the peer, and nothing on either side can see the difference. Whether the
 * runtime starts its tasks through this wrapper is not testable here, because building an
 * `UdbRuntime` needs an Android context; the wrapper's own behaviour is.
 */
class NamedTasksTest {

    private val lines = mutableListOf<String>()

    @Before
    fun setUp() {
        SessionLog.sink = { line -> synchronized(lines) { lines.add(line) } }
    }

    @After
    fun tearDown() {
        SessionLog.sink = { }
    }

    private fun pool() = Executors.newCachedThreadPool { runnable ->
        Thread(runnable, "named-tasks-test").apply { isDaemon = true }
    }

    /** The log is written from the task's own thread, so the read has to wait for it. */
    private fun awaitLine(): String {
        val deadline = System.currentTimeMillis() + 2_000L
        while (lines.isEmpty() && System.currentTimeMillis() < deadline) Thread.sleep(5)
        return lines.firstOrNull() ?: ""
    }

    @Test
    fun aTaskThatThrowsIsReportedByNameWithTheThrowableThatKilledIt() {
        val tasks = NamedTasks(pool())
        tasks.start("transferPump") { throw IllegalStateException("the queue was empty") }
        val line = awaitLine()
        assertTrue("nothing was reported: $line", line.contains("ev=task_failed"))
        assertTrue("the task was not named: $line", line.contains("task=transferPump"))
        assertTrue(
            "the throwable was not carried: $line",
            line.contains("IllegalStateException") && line.contains("the queue was empty"),
        )
        assertTrue("the reporting thread was not: $line", line.contains("thread=named-tasks-test"))
    }

    @Test
    fun aTaskThatFinishesQuietlyReportsNothing() {
        val finished = LinkedBlockingQueue<String>()
        val tasks = NamedTasks(pool())
        tasks.start("readLoop") { finished.offer("done") }
        assertEquals("the body did not run", "done", finished.poll(2, TimeUnit.SECONDS))
        Thread.sleep(50)
        assertEquals("a task that ended normally was reported: $lines", 0, lines.size)
    }

    @Test
    fun oneTaskDyingDoesNotStopTheNextOneFromRunning() {
        val tasks = NamedTasks(pool())
        val ran = LinkedBlockingQueue<String>()
        tasks.start("heartbeatLoop") { throw RuntimeException("gone") }
        awaitLine()
        tasks.start("transferPump") { ran.offer("still here") }
        assertEquals("the pool was poisoned by the first failure", "still here", ran.poll(2, TimeUnit.SECONDS))
    }
}
