package app.udb.android

import java.util.concurrent.ExecutorService

/**
 * A long-lived task started on a shared pool, with its death reported.
 *
 * [ExecutorService.submit] hands back a `Future`, and a body that throws puts its exception in
 * that `Future` rather than on the thread - so unless someone calls `get`, which nobody in this
 * app does, the task just stops. The session then keeps every property that looks healthy from
 * the outside: the socket is open, heartbeats are answered, the reader is running - while the
 * work that task was doing simply no longer happens, and neither device can tell that from a
 * peer that chose to ignore it.
 *
 * Naming the task is the point. `ev=task_failed task=transferPump` says which promise this
 * device stopped keeping, and it is the line whose absence made a session with no consumer of
 * its incoming transfer offers indistinguishable from a session that had nothing to consume.
 */
class NamedTasks(private val io: ExecutorService) {

    /** Run [body] on the pool; report it, by name, if it stops by throwing. */
    fun start(name: String, body: () -> Unit) {
        io.submit {
            try {
                body()
            } catch (failure: Throwable) {
                SessionLog.line(
                    "udb-app ts=${System.currentTimeMillis()} ev=task_failed task=$name " +
                        "thread=${Thread.currentThread().name} " +
                        "error=${failure.javaClass.simpleName}: ${failure.message}",
                )
            }
        }
    }
}
