package app.udb.android

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = Color(0xFF06070A),
                ) {
                    Column(
                        modifier = Modifier.padding(24.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Text("Universal Device Bridge", color = Color(0xFFE8EDE9), style = MaterialTheme.typography.headlineMedium)
                        Text("Android ⇄ Windows over local Wi-Fi and direct peer links.", color = Color(0xFF8A94A0))
                        val report = remember { runSelfTest() }
                        Text(report.text, color = if (report.ok) Color(0xFF8DF0AD) else Color(0xFFF472B6))
                    }
                }
            }
        }
    }
}

data class SelfTestResult(val ok: Boolean, val text: String)

/** Exercises the real Kotlin protocol mirror: framing + chunked SHA-256. */
fun runSelfTest(): SelfTestResult {
    val payload = ByteArray(50_000) { (it % 253).toByte() }
    val chunkBytes = Protocol.encodeChunk(streamId = 1, seq = 0, offset = 0, final = true, data = payload)
    val frame = Protocol.encodeFrame(Protocol.KIND_DATA, chunkBytes)
    val decoded = Protocol.decodeChunk(frame.copyOfRange(5, frame.size))
    val ok = decoded.verify() && decoded.data.contentEquals(payload) && decoded.final
    return if (ok) {
        SelfTestResult(true, "Protocol self-test OK: ${payload.size} bytes, SHA-256 ${Protocol.hex(Protocol.sha256(payload)).take(16)}…")
    } else {
        SelfTestResult(false, "Protocol self-test FAILED")
    }
}
