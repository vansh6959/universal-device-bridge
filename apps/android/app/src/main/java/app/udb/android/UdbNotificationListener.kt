package app.udb.android

import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification

/**
 * Android NotificationListenerService implementation.
 *
 * Captures post and removal lifecycle events from the operating system and delegates
 * them directly to [UdbNotificationBridge]. No notification content is persisted to
 * disk or SQLite; all state is memory-held and cleared immediately upon listener disconnect.
 */
class UdbNotificationListener : NotificationListenerService() {

    override fun onListenerConnected() {
        super.onListenerConnected()
        UdbNotificationBridge.registerListener(this)
        SessionLog.line("udb-notif ts=${System.currentTimeMillis()} ev=listener_connected")
    }

    override fun onListenerDisconnected() {
        super.onListenerDisconnected()
        UdbNotificationBridge.unregisterListener()
        SessionLog.line("udb-notif ts=${System.currentTimeMillis()} ev=listener_disconnected")
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        sbn?.let { UdbNotificationBridge.onNotificationPosted(it) }
    }

    override fun onNotificationRemoved(sbn: StatusBarNotification?) {
        sbn?.let { UdbNotificationBridge.onNotificationRemoved(it) }
    }
}
