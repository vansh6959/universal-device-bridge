package app.udb.android

/**
 * What a device can do to its own clipboard.
 *
 * The real implementation lives in Plan B and is the only place `ClipboardManager`
 * is touched, for two reasons: the JVM test suite has no Android framework (the
 * same reason `SessionLog.sink` is swapped in DemuxTest), and the whole rule set
 * must be testable without a device in the loop.
 *
 * Mirrors `udb_net::clipboard::ClipboardBridge`.
 */
interface ClipboardBridge {
    /** The current text, or null when there is nothing readable. */
    fun read(): String?

    /**
     * Put [text] on the clipboard, marked as coming from [origin].
     *
     * [origin] must be THIS device's id, never the peer's: recognition of our own
     * writes is by self-comparison in [ClipboardState.noteLocalChange], so marking
     * an applied peer item with the peer's id would defeat loop suppression
     * entirely. The peer is remembered separately as the held clip's owner.
     */
    fun write(text: String, origin: String)

    /** Whose write the current content is, as marked when it was written. */
    fun origin(): String?
}
