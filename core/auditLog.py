# ==============================
# Shared audit log (application_log database)
# ==============================
# Every audit event is still written to this system's own audit_logs_event
# table (see post_event_log in services/getUserAuth.py). It is ALSO copied to the
# shared application_log database that the SIEM team reads, tagged with this
# application's name. Table definition: docs/db/application_log.sql.
#
# How the copy works:
# - The local insert runs inside the caller's transaction. The copy is held on
#   that connection and only sent once the transaction commits; a rollback
#   discards it. So the shared log never shows an action that was undone.
# - Sending happens on a background thread, so a slow or unreachable log
#   database never slows down or breaks a request. Failed sends are retried a
#   few times, then reported in the server log (the event is still in the
#   local table).
# - Turned on by setting AUDIT_DB_NAME in the env file; otherwise only the
#   local table is written.

# ==============================
# Standard Library
# ==============================
import time
import queue
import atexit
import threading
from datetime import datetime, timezone

# ==============================
# Third-Party Libraries
# ==============================
import psycopg2
from psycopg2.extensions import connection as PgConnection, TRANSACTION_STATUS_INERROR

# ==============================
# Internal Modules
# ==============================
from core.config import settings

CONNECT_TIMEOUT_SECONDS = 5
SEND_ATTEMPTS = 3
RETRY_WAIT_SECONDS = 2
MAX_WAITING_EVENTS = 10000
SHUTDOWN_WAIT_SECONDS = 5

INSERT_SQL = """
    INSERT INTO audit_logs_event
    (application, email, user_id, user_ip, event_message, status, action_type, "timestamp")
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
"""


# Short description for the server log (no email or IP)
def _describe(event) -> str:
    application, email, user_id, user_ip, event_message, status, action_type, timestamp = event
    return f"{action_type} / {status} at {timestamp.isoformat()}"


def enabled() -> bool:
    return bool(settings.AUDIT_DB_NAME)


def _connect():
    connection = psycopg2.connect(
        host=settings.AUDIT_DB_HOST,
        port=settings.AUDIT_DB_PORT,
        user=settings.AUDIT_DB_USER,
        password=settings.AUDIT_DB_PASSWORD,
        database=settings.AUDIT_DB_NAME,
        connect_timeout=CONNECT_TIMEOUT_SECONDS
    )
    connection.autocommit = True  # each event is saved on its own
    return connection


# ==============================
# Connection class for the application's read/write pool
# ==============================
# Holds the shared-log copies made during a transaction and sends them when
# the transaction commits.
class AuditConnection(PgConnection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.pending_audit_events = []

    def commit(self):
        # A failed transaction "commits" as a rollback in PostgreSQL: drop its events
        failed = self.info.transaction_status == TRANSACTION_STATUS_INERROR
        super().commit()
        events, self.pending_audit_events = self.pending_audit_events, []
        if not failed:
            for event in events:
                _send(event)

    def rollback(self):
        self.pending_audit_events = []
        super().rollback()


# Called by post_event_log after the local insert succeeded
def queue_shared_event(conn, email, user_id, user_ip, event_message, status, action_type):
    if not enabled():
        return

    event = (
        settings.AUDIT_APPLICATION,
        email,
        str(user_id) if user_id is not None else None,
        user_ip,
        event_message,
        status,
        action_type,
        datetime.now(timezone.utc),  # time of the event, not of the send
    )

    if isinstance(conn, AuditConnection):
        conn.pending_audit_events.append(event)  # sent when the caller commits
    else:
        _send(event)


# ==============================
# Background sender
# ==============================
_waiting = queue.Queue(maxsize=MAX_WAITING_EVENTS)
_sender = None
_sender_lock = threading.Lock()


def _send(event):
    global _sender
    with _sender_lock:
        if _sender is None:
            _sender = threading.Thread(target=_send_loop, name="audit-log-sender", daemon=True)
            _sender.start()
    try:
        _waiting.put_nowait(event)
    except queue.Full:
        print(f"[audit] shared audit log queue full, event not copied: {_describe(event)}")


def _send_loop():
    connection = None
    while True:
        event = _waiting.get()
        try:
            for attempt in range(1, SEND_ATTEMPTS + 1):
                try:
                    if connection is None or connection.closed:
                        connection = _connect()
                    with connection.cursor() as cursor:
                        cursor.execute(INSERT_SQL, event)
                    break
                except Exception as e:
                    print(f"[audit] shared audit log write failed (attempt {attempt}): {repr(e)}")
                    if connection is not None:
                        try:
                            connection.close()
                        except Exception:
                            pass
                    connection = None
                    if attempt < SEND_ATTEMPTS:
                        time.sleep(RETRY_WAIT_SECONDS)
            else:
                # Not printing the user's email/IP; the full event is in the local table
                print(f"[audit] event not copied to shared audit log: {_describe(event)}")
        finally:
            _waiting.task_done()


# On shutdown, give events still waiting a few seconds to be sent
@atexit.register
def _flush_on_exit():
    deadline = time.monotonic() + SHUTDOWN_WAIT_SECONDS
    while _waiting.unfinished_tasks and time.monotonic() < deadline:
        time.sleep(0.1)


# ==============================
# Health check
# ==============================
def check_connection() -> str:
    if not enabled():
        return "not configured"

    connection = None
    try:
        connection = _connect()
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")  # the writer may only INSERT, so no table read
        return "ok"
    except Exception as e:
        print(f"[health] shared audit log database check failed: {repr(e)}")
        return "failed"
    finally:
        if connection is not None:
            connection.close()
