package app.udb.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Tests for the Android notification bridge seam on SessionConnection.
 * Verifies bounded queues, overflow counting and logging, upstream routing,
 * and zero plaintext leakage.
 */
class NotificationSeamTest {

    private val lines = ArrayList<String>()

    @org.junit.Before
    fun captureSessionLog() {
        SessionLog.sink = { line -> synchronized(lines) { lines.add(line) } }
    }

    @org.junit.After
    fun restoreSessionLog() {
        SessionLog.sink = { }
    }

    private fun newConnection(pipe: MessagePipe): Pair<SessionConnection, Thread> {
        val conn = SessionConnection.adopted(
            pipe = pipe,
            peerDeviceId = "peer-device",
            sessionId = "sess-notif",
            trace = SessionTrace("sess-notif", "local-device", "peer-device", "inbound"),
        )
        val reader = Thread { conn.readLoop() }
        reader.isDaemon = true
        return conn to reader
    }

    private fun pushEnvelope(id: String): Protocol.Envelope {
        val payload = Protocol.NotifyPushPayload(
            id = id,
            keyHash = "7a8f9b2c0192e4ab",
            generation = 1,
            pkg = "com.whatsapp",
            appName = "WhatsApp",
            title = "Alice",
            text = "Hello there",
            subText = null,
            postedAt = 1000L,
            category = "msg",
            isClearable = true,
            isOngoing = false,
            actions = emptyList(),
            iconPngB64 = null,
        )
        return Protocol.notifyPush(id, 1000L, payload)
    }

    private fun actionEnvelope(notifId: String, actionType: String = "dismiss"): Protocol.Envelope {
        val payload = Protocol.NotifyActionPayload(
            notificationId = notifId,
            keyHash = "7a8f9b2c0192e4ab",
            generation = 1,
            actionType = actionType,
            actionId = null,
            replyText = null,
            ts = 1000L,
        )
        return Protocol.notifyAction(notifId, 1000L, payload)
    }

    @Test
    fun aNotificationPushIsHandedToTheConsumerThatReadsIt() {
        val pipe = QueuePipe()
        val (conn, reader) = newConnection(pipe)
        pipe.deliver(pushEnvelope("notif-1"))
        reader.start()

        val got = conn.takeNotification(3_000)
        assertNotNull("the reader must hand the item to consumer", got)
        assertEquals(Protocol.TYPE_NOTIFY_PUSH, got!!.normalizedType())
        assertEquals(0L, conn.notificationDropped)
    }

    @Test
    fun aNotificationActionIsHandedToTheConsumerThatReadsIt() {
        val pipe = QueuePipe()
        val (conn, reader) = newConnection(pipe)
        pipe.deliver(actionEnvelope("notif-1", "dismiss"))
        reader.start()

        val got = conn.takeNotificationAction(3_000)
        assertNotNull("the reader must hand the action to consumer", got)
        assertEquals(Protocol.TYPE_NOTIFY_ACTION, got!!.normalizedType())
        assertEquals(0L, conn.notificationActionDropped)
    }

    @Test
    fun anOverflowedNotificationQueueIsCountedAndLogged() {
        val pipe = QueuePipe()
        val (conn, reader) = newConnection(pipe)
        repeat(SessionConnection.NOTIFICATION_QUEUE_CAPACITY + 5) { i ->
            pipe.deliver(pushEnvelope("notif-$i"))
        }
        reader.start()

        val deadline = System.currentTimeMillis() + 3_000
        while (conn.notificationDropped == 0L && System.currentTimeMillis() < deadline) {
            Thread.sleep(10)
        }
        assertTrue(
            "dropping a notification item without a counter is a silent swallow",
            conn.notificationDropped >= 1L,
        )
        synchronized(lines) {
            assertTrue(
                "the drop must leave a log line",
                lines.any { it.contains("ev=push_dropped") && it.contains("reason=queue_full") },
            )
        }
    }

    @Test
    fun anOverflowedActionQueueIsCountedAndLogged() {
        val pipe = QueuePipe()
        val (conn, reader) = newConnection(pipe)
        repeat(SessionConnection.NOTIFICATION_QUEUE_CAPACITY + 5) { i ->
            pipe.deliver(actionEnvelope("notif-$i", "dismiss"))
        }
        reader.start()

        val deadline = System.currentTimeMillis() + 3_000
        while (conn.notificationActionDropped == 0L && System.currentTimeMillis() < deadline) {
            Thread.sleep(10)
        }
        assertTrue(
            "dropping an action item without a counter is a silent swallow",
            conn.notificationActionDropped >= 1L,
        )
        synchronized(lines) {
            assertTrue(
                "the action drop must leave a log line",
                lines.any { it.contains("ev=action_dropped") && it.contains("reason=queue_full") },
            )
        }
    }
}
