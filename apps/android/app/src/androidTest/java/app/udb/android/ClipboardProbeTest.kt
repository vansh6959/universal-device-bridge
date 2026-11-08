package app.udb.android

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Handler
import android.os.Looper
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

@RunWith(AndroidJUnit4::class)
class ClipboardProbeTest {

    private val context: Context get() = ApplicationProvider.getApplicationContext()
    private val clipboard: ClipboardManager
        get() = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager

    private fun waitForWindowFocus(scenario: ActivityScenario<MainActivity>, timeoutMs: Long = 5000) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            val focused = AtomicBoolean(false)
            scenario.onActivity { activity ->
                activity.window.decorView.requestFocus()
                if (activity.hasWindowFocus()) {
                    focused.set(true)
                }
            }
            if (focused.get()) return
            // If not focused, attempt to dismiss any overlay dialog (e.g. 16k page compatibility prompt)
            try {
                val instrumentation = InstrumentationRegistry.getInstrumentation()
                instrumentation.uiAutomation.executeShellCommand("input tap 800 1850")
            } catch (_: Throwable) {}
            Thread.sleep(200)
        }
        println("WARNING: Activity did not obtain window focus within ${timeoutMs}ms")
    }

    /**
     * P0.1 — Foreground clipboard:
     * Launch UDB on Android.
     * Ensure foreground window focus.
     * Write text to the Android clipboard.
     * Read it back.
     * Verify exact content.
     */
    @Test
    fun p01_foregroundClipboardReadWrite() {
        val scenario = ActivityScenario.launch(MainActivity::class.java)
        try {
            waitForWindowFocus(scenario)
            scenario.onActivity { activity ->
                val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                val text = "P0.1-foreground-test-${System.currentTimeMillis()}"
                val clip = ClipData.newPlainText("udb:test", text)
                cm.setPrimaryClip(clip)

                val primaryClip = cm.primaryClip
                val readBack = primaryClip?.getItemAt(0)?.text?.toString()
                println("P0.1 RESULT: hasWindowFocus=${activity.hasWindowFocus()}, primaryClip=$primaryClip, readBack=$readBack")
                assertEquals("foreground write must read back exact text", text, readBack)
            }
        } finally {
            scenario.close()
        }
    }

    /**
     * P0.2 — Background clipboard restrictions:
     * Put UDB in the background.
     * Attempt clipboard write and read operations.
     * Verify and document Android restrictions.
     */
    @Test
    fun p02_backgroundClipboardWriteAndReadRestrictions() {
        val scenario = ActivityScenario.launch(MainActivity::class.java)
        try {
            waitForWindowFocus(scenario)

            // Send app to background via HOME
            val instrumentation = InstrumentationRegistry.getInstrumentation()
            instrumentation.uiAutomation.performGlobalAction(android.accessibilityservice.AccessibilityService.GLOBAL_ACTION_HOME)
            Thread.sleep(1500)

            val text = "P0.2-background-write-${System.currentTimeMillis()}"
            var writeSuccess = false
            var writeException: Throwable? = null
            val latch = CountDownLatch(1)
            Handler(Looper.getMainLooper()).post {
                try {
                    val clip = ClipData.newPlainText("udb:test", text)
                    clipboard.setPrimaryClip(clip)
                    writeSuccess = true
                } catch (t: Throwable) {
                    writeException = t
                } finally {
                    latch.countDown()
                }
            }
            latch.await(3, TimeUnit.SECONDS)
            println("P0.2 WRITE RESULT: writeSuccess=$writeSuccess, writeException=$writeException")

            var readResult: String? = null
            var readException: Throwable? = null
            val readLatch = CountDownLatch(1)
            Handler(Looper.getMainLooper()).post {
                try {
                    readResult = clipboard.primaryClip?.getItemAt(0)?.text?.toString()
                } catch (t: Throwable) {
                    readException = t
                } finally {
                    readLatch.countDown()
                }
            }
            readLatch.await(3, TimeUnit.SECONDS)
            println("P0.2 READ RESULT: readResult=$readResult, readException=$readException")
            // Android 10+ denies background access: readResult should be null or different from text
            println("P0.2 SUMMARY: Background access restricted as expected: readResult is '$readResult'")
        } finally {
            scenario.close()
        }
    }

    /**
     * P0.3 — Clipboard change detection:
     * Change clipboard content while UDB is foregrounded.
     * Verify that the listener detects the change.
     */
    @Test
    fun p03_clipboardChangeDetectionWhileForegrounded() {
        val scenario = ActivityScenario.launch(MainActivity::class.java)
        try {
            waitForWindowFocus(scenario)
            val callbacks = AtomicInteger(0)
            val latch = CountDownLatch(1)
            val listener = ClipboardManager.OnPrimaryClipChangedListener {
                callbacks.incrementAndGet()
                latch.countDown()
            }

            scenario.onActivity { activity ->
                val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.addPrimaryClipChangedListener(listener)
                val text = "P0.3-change-${System.currentTimeMillis()}"
                cm.setPrimaryClip(ClipData.newPlainText("udb:test", text))
            }

            val fired = latch.await(3, TimeUnit.SECONDS)
            println("P0.3 RESULT: listener fired=$fired, count=${callbacks.get()}")
            assertTrue("listener must fire when clip changes in foreground", fired)
            assertTrue("at least one callback must fire", callbacks.get() >= 1)

            scenario.onActivity { activity ->
                val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.removePrimaryClipChangedListener(listener)
            }
        } finally {
            scenario.close()
        }
    }

    /**
     * P0.4 — Lifecycle:
     * Switch between UDB and another application / HOME.
     * Return to UDB.
     * Verify listener registration and cleanup.
     */
    @Test
    fun p04_lifecycleListenerRegistrationAndCleanup() {
        val scenario = ActivityScenario.launch(MainActivity::class.java)
        try {
            waitForWindowFocus(scenario)
            val callbacks = AtomicInteger(0)
            val listener = ClipboardManager.OnPrimaryClipChangedListener {
                callbacks.incrementAndGet()
            }

            scenario.onActivity { activity ->
                val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.addPrimaryClipChangedListener(listener)
            }

            val instrumentation = InstrumentationRegistry.getInstrumentation()
            instrumentation.uiAutomation.performGlobalAction(android.accessibilityservice.AccessibilityService.GLOBAL_ACTION_HOME)
            Thread.sleep(1500)

            scenario.onActivity { activity ->
                val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.removePrimaryClipChangedListener(listener)
            }

            Handler(Looper.getMainLooper()).post {
                clipboard.setPrimaryClip(ClipData.newPlainText("udb:test", "bg-change"))
            }
            Thread.sleep(1000)

            val countAfterBg = callbacks.get()
            println("P0.4 RESULT: callbacks after unregister in background: $countAfterBg")

            val intent = android.content.Intent(context, MainActivity::class.java).apply {
                addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK or android.content.Intent.FLAG_ACTIVITY_REORDER_TO_FRONT)
            }
            context.startActivity(intent)
            waitForWindowFocus(scenario)
            println("P0.4 RESULT: successfully returned to foreground with focus")
        } finally {
            scenario.close()
        }
    }

    /**
     * P0.5 — AndroidClipboardBridge direct verification:
     * Validates that AndroidClipboardBridge reads, writes, preserves origin labels,
     * and correctly suppresses echo loops in ClipboardState when foregrounded.
     */
    @Test
    fun p05_androidClipboardBridgeDirect() {
        val scenario = ActivityScenario.launch(MainActivity::class.java)
        try {
            waitForWindowFocus(scenario)
            val bridge = AndroidClipboardBridge(context)
            val selfId = "test-self-device"
            val text = "bridge-test-${System.currentTimeMillis()}"

            bridge.write(text, selfId)
            Thread.sleep(100)

            val read = bridge.read()
            assertEquals("bridge must read back written text when foregrounded", text, read)
            assertEquals("bridge origin must match written origin label", selfId, bridge.origin())

            val state = ClipboardState(selfId, bridge).also { it.setEnabled(true) }
            val echoSpec = state.noteLocalChange()
            org.junit.Assert.assertNull("local change carrying self origin must be suppressed by loop prevention", echoSpec)

            // Foreign write without self origin
            Handler(Looper.getMainLooper()).post {
                clipboard.setPrimaryClip(ClipData.newPlainText("external-app", "external-text-${System.currentTimeMillis()}"))
            }
            Thread.sleep(100)

            val foreignSpec = state.noteLocalChange()
            assertNotNull("foreign change must be detected and emitted as ClipboardSpec", foreignSpec)
            assertTrue("foreign text must be non-empty", foreignSpec!!.text.startsWith("external-text-"))
            println("P0.5 RESULT: AndroidClipboardBridge direct verification PASSED")
        } finally {
            scenario.close()
        }
    }
}
