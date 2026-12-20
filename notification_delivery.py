import base64
import json
import logging
import os
import re
import smtplib
import ssl
from contextlib import closing
from email.message import EmailMessage
from urllib.parse import urlsplit

try:
    from pywebpush import WebPushException, webpush
except ImportError:
    webpush = None

    class WebPushException(Exception):
        pass

from database import get_connection

logger = logging.getLogger(__name__)


def push_config():
    config = tuple(os.getenv(key) for key in (
        "RAILWAY_VAPID_PUBLIC_KEY", "RAILWAY_VAPID_PRIVATE_KEY", "RAILWAY_VAPID_SUBJECT"
    ))
    return config if webpush is not None and all(config) else None


def email_config():
    host, sender = os.getenv("RAILWAY_SMTP_HOST"), os.getenv("RAILWAY_SMTP_FROM")
    return (host, sender) if host and sender else None


def valid_subscription(subscription):
    endpoint = subscription["endpoint"]
    if not isinstance(endpoint, str) or len(endpoint) > 2048:
        raise ValueError
    url = urlsplit(endpoint)
    host = url.hostname or ""
    trusted = host in ("fcm.googleapis.com", "web.push.apple.com") or host.endswith((
        ".notify.windows.com", ".push.services.mozilla.com", ".web.push.apple.com"
    ))
    if (not trusted or url.scheme != "https" or url.port not in (443, None)
        or url.username or url.password or url.fragment or not url.path):
        raise ValueError
    keys = subscription["keys"]
    values = keys["p256dh"], keys["auth"]
    for value, length in zip(values, (65, 16)):
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{20,90}", value):
            raise ValueError
        if len(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))) != length:
            raise ValueError
    return endpoint, *values


def send_email(config, address, body):
    host, sender = config
    port = int(os.getenv("RAILWAY_SMTP_PORT", "587"))
    context = ssl.create_default_context()
    message = EmailMessage()
    message["From"], message["To"], message["Subject"] = sender, address, "Railway Pro"
    message.set_content(body)
    server = smtplib.SMTP_SSL(host, port, timeout=10, context=context) if port == 465 else (
        smtplib.SMTP(host, port, timeout=10)
    )
    with server:
        if port != 465:
            server.starttls(context=context)
        username = os.getenv("RAILWAY_SMTP_USERNAME")
        if username:
            server.login(username, os.environ["RAILWAY_SMTP_PASSWORD"])
        server.send_message(message)


def deliver_reminders(format_reminder, now, departure_at):
    push, email = push_config(), email_config()
    if not (push or email):
        return
    with closing(get_connection()) as conn:
        tasks = conn.execute("""
            SELECT d.*, b.status AS booking_status, t.train_number, t.departure_city,
                   t.arrival_city, t.train_date, t.departure_time, b.email,
                   s.endpoint, s.p256dh, s.auth, COALESCE(s.language, u.language, 'kk') AS language
            FROM reminder_deliveries d
            JOIN departure_reminders r ON r.id = d.reminder_id
            JOIN bookings b ON b.id = r.booking_id
            JOIN trains t ON t.id = b.train_id
            JOIN users u ON u.id = r.user_id
            LEFT JOIN push_subscriptions s ON d.channel = 'push' AND s.id = d.destination
                AND s.user_id = r.user_id
                AND EXISTS (SELECT 1 FROM user_sessions us WHERE us.token_hash = s.session_hash
                            AND datetime(us.expires_at) > datetime('now'))
            WHERE d.status = 'queued'
              AND ((d.channel = 'push' AND ?) OR (d.channel = 'email' AND ?))
            ORDER BY d.reminder_id LIMIT 100
        """, (bool(push), bool(email))).fetchall()
        for row in tasks:
            key = row["reminder_id"], row["channel"], row["destination"]
            with conn:
                claimed = conn.execute("""
                    UPDATE reminder_deliveries SET status = 'sending'
                    WHERE reminder_id = ? AND channel = ? AND destination = ? AND status = 'queued'
                """, key).rowcount
            if not claimed:
                continue
            status = "skipped"
            try:
                active = conn.execute("""
                    SELECT b.status FROM bookings b JOIN departure_reminders r ON r.booking_id = b.id
                    WHERE r.id = ?
                """, (row["reminder_id"],)).fetchone()
                if active and active[0] == "confirmed" and departure_at(row) > now():
                    kind = conn.execute("SELECT reminder_type FROM departure_reminders WHERE id = ?",
                                        (row["reminder_id"],)).fetchone()[0]
                    body = format_reminder(row, kind, row["language"])
                    if row["channel"] == "email":
                        send_email(email, row["email"], body)
                        status = "sent"
                    elif row["endpoint"]:
                        webpush(
                            subscription_info={"endpoint": row["endpoint"],
                                               "keys": {"p256dh": row["p256dh"], "auth": row["auth"]}},
                            data=json.dumps({"body": body, "tag": f"railway-reminder-{key[0]}"}),
                            vapid_private_key=push[1], vapid_claims={"sub": push[2]},
                            ttl=max(0, min(3600, int((departure_at(row) - now()).total_seconds()))),
                            timeout=10,
                        )
                        status = "sent"
            except WebPushException as error:
                status = "failed"
                if error.response is not None and error.response.status_code in (404, 410):
                    with conn:
                        conn.execute("DELETE FROM push_subscriptions WHERE id = ? AND endpoint = ?",
                                     (row["destination"], row["endpoint"]))
                else:
                    logger.warning("Web Push delivery failed for reminder %s", key[0])
            except (OSError, ValueError, KeyError, smtplib.SMTPException):
                status = "failed"
                logger.warning("%s delivery failed for reminder %s", key[1], key[0])
            with conn:
                conn.execute("""
                    UPDATE reminder_deliveries SET status = ?
                    WHERE reminder_id = ? AND channel = ? AND destination = ?
                """, (status, *key))


