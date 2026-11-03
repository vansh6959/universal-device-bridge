package app.udb.android

import android.content.Context
import android.os.Handler
import android.os.Looper
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * The property this file exists to keep: the work that turns the stored device material into
 * usable crypto objects must not happen on the main thread.
 *
 * It did happen there once. A system trace of a real ANR caught the main thread inside
 * BouncyCastleProvider setup, reached from Tls.bc <- Tls.parseCertificate <-
 * UdbRuntime.loadOrCreateCertificate <- UdbRuntime.<init> <- MainActivity.onCreate, with the
 * activity-launch message already 5,287 ms old - past the input-dispatch watchdog on a cold
 * process. Provider construction, two X.509 parses and an EC key factory were the whole of what
 * that message was doing, and none of it is a decision the user has taken yet.
 *
 * The assertion is about which thread, not about elapsed time: a duration threshold would only
 * measure how loaded the host is, and would fail for reasons unrelated to this defect.
 */
@RunWith(AndroidJUnit4::class)
class StartupThreadingTest {

    @Test
    fun materialIsNotPreparedOnTheMainThread() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        // Exactly what MainActivity.onCreate does, on exactly the thread it does it on.
        val runtime = callOnMain { UdbRuntime(context).also { it.start() } }
        try {
            val prepared = waitUntilPrepared(runtime)
            assertNotNull("nothing prepared the device material", prepared)
            assertTrue(
                "prepared on '${runtime.materialPreparedOn}' in ${runtime.materialPreparationMillis}ms;" +
                    " MainActivity.onCreate runs on 'main', and preparing it there is what held the" +
                    " UI thread past the input watchdog",
                runtime.materialPreparedOn != "main",
            )
        } finally {
            callOnMain { runtime.shutdown(); Unit }
        }
    }

    /** Waits for the background preparation to report, rather than assuming a duration. */
    private fun waitUntilPrepared(runtime: UdbRuntime): String? {
        val deadline = System.currentTimeMillis() + WAIT_MS
        while (runtime.materialPreparedOn == null && System.currentTimeMillis() < deadline) {
            Thread.sleep(20L)
        }
        return runtime.materialPreparedOn
    }

    /**
     * Runs body on the application's own main thread and waits for it, the way the framework runs
     * Activity.onCreate. Not Instrumentation.runOnMainSync: that overload is not resolvable from
     * Kotlin against this SDK's stubs.
     */
    private fun <T> callOnMain(body: () -> T): T {
        val value = AtomicReference<T>()
        val error = AtomicReference<Throwable>()
        val done = CountDownLatch(1)
        Handler(Looper.getMainLooper()).post {
            try {
                value.set(body())
            } catch (t: Throwable) {
                error.set(t)
            } finally {
                done.countDown()
            }
        }
        if (!done.await(WAIT_MS, TimeUnit.MILLISECONDS)) {
            throw AssertionError("the main thread never completed the startup block")
        }
        error.get()?.let { throw it }
        return value.get()!!
    }

    /** A cold, interpreted debug process can take tens of seconds to load Bouncy Castle's
     * algorithm mappings; this is a wait, not a budget. */
    companion object {
        private const val WAIT_MS = 120_000L
    }
}
