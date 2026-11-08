package app.udb.android

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

/**
 * Concrete Android clipboard bridge wrapping [ClipboardManager].
 *
 * Implements [ClipboardBridge] for live OS clipboard integration.
 * In accordance with Android 10+ background clipboard restrictions:
 *  - Reads succeed only when the app has window focus.
 *  - Writes are marked with origin label matching this device's id for loop suppression.
 *  - Dispatches calls to the main looper where ClipboardManager requires it.
 */
class AndroidClipboardBridge(
    context: Context,
) : ClipboardBridge {

    private val appContext = context.applicationContext
    private val mainHandler = Handler(Looper.getMainLooper())

    @Volatile
    private var lastWrittenOrigin: String? = null
    @Volatile
    private var lastWrittenSha: String? = null

    private val clipboardManager: ClipboardManager? by lazy {
        try {
            appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        } catch (e: Exception) {
            null
        }
    }

    override fun read(): String? {
        val cm = clipboardManager ?: return null
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return readInternal(cm)
        }
        val future = CompletableFuture<String?>()
        mainHandler.post {
            future.complete(readInternal(cm))
        }
        return try {
            future.get(1, TimeUnit.SECONDS)
        } catch (e: Exception) {
            null
        }
    }

    private fun readInternal(cm: ClipboardManager): String? {
        return try {
            val clip = cm.primaryClip ?: return null
            if (clip.itemCount == 0) return null
            clip.getItemAt(0)?.text?.toString()
        } catch (e: Exception) {
            null
        }
    }

    override fun write(text: String, origin: String) {
        lastWrittenOrigin = origin
        lastWrittenSha = Protocol.hex(Protocol.sha256(text.toByteArray(Charsets.UTF_8)))
        val cm = clipboardManager ?: return
        if (Looper.myLooper() == Looper.getMainLooper()) {
            writeInternal(cm, text, origin)
        } else {
            mainHandler.post {
                writeInternal(cm, text, origin)
            }
        }
    }

    private fun writeInternal(cm: ClipboardManager, text: String, origin: String) {
        try {
            val clip = ClipData.newPlainText(origin, text)
            cm.setPrimaryClip(clip)
        } catch (e: Exception) {
            // Background write might fail or throw on Android 10+
        }
    }

    override fun origin(): String? {
        val cm = clipboardManager ?: return lastWrittenOrigin
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return originInternal(cm)
        }
        val future = CompletableFuture<String?>()
        mainHandler.post {
            future.complete(originInternal(cm))
        }
        return try {
            future.get(1, TimeUnit.SECONDS)
        } catch (e: Exception) {
            lastWrittenOrigin
        }
    }

    private fun originInternal(cm: ClipboardManager): String? {
        return try {
            val clip = cm.primaryClip ?: return null
            val label = clip.description?.label?.toString()
            if (label == lastWrittenOrigin) {
                return lastWrittenOrigin
            }
            // If the platform/emulator altered the label (e.g. "host clipboard"), check content sha match
            val currentSha = if (clip.itemCount > 0) {
                clip.getItemAt(0)?.text?.toString()?.let {
                    Protocol.hex(Protocol.sha256(it.toByteArray(Charsets.UTF_8)))
                }
            } else null
            if (currentSha != null && currentSha == lastWrittenSha) {
                return lastWrittenOrigin
            }
            label
        } catch (e: Exception) {
            lastWrittenOrigin
        }
    }

    /**
     * Check if the primary clip is marked sensitive (e.g. copied from a password manager).
     * Supported via ClipDescription extras on Android 13+ (API 33).
     */
    fun isSensitive(): Boolean {
        val cm = clipboardManager ?: return false
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return isSensitiveInternal(cm)
        }
        val future = CompletableFuture<Boolean>()
        mainHandler.post {
            future.complete(isSensitiveInternal(cm))
        }
        return try {
            future.get(1, TimeUnit.SECONDS) ?: false
        } catch (e: Exception) {
            false
        }
    }

    private fun isSensitiveInternal(cm: ClipboardManager): Boolean {
        return try {
            val clip = cm.primaryClip ?: return false
            val extras = clip.description.extras ?: return false
            extras.getBoolean("android.content.extra.IS_SENSITIVE", false)
        } catch (e: Exception) {
            false
        }
    }

    fun registerListener(listener: ClipboardManager.OnPrimaryClipChangedListener) {
        mainHandler.post {
            try {
                clipboardManager?.addPrimaryClipChangedListener(listener)
            } catch (e: Exception) {
                // Ignore listener registration failure
            }
        }
    }

    fun unregisterListener(listener: ClipboardManager.OnPrimaryClipChangedListener) {
        mainHandler.post {
            try {
                clipboardManager?.removePrimaryClipChangedListener(listener)
            } catch (e: Exception) {
                // Ignore listener unregistration failure
            }
        }
    }
}
