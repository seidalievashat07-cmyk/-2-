import base64
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from unittest.mock import patch
from pathlib import Path


class RailwayEndToEnd(unittest.TestCase):
    def test_ticket_checkout_and_reminders(self):
        # Run in a subprocess so importing the app can't open the local production DB.
        with tempfile.TemporaryDirectory() as folder:
            env = {key: val for key, val in os.environ.items() if not key.startswith("RAILWAY_")}
            env["RAILWAY_DB_PATH"] = str(Path(folder) / "test.db")
            result = subprocess.run(
                [sys.executable, "-X", "utf8", str(Path(__file__).resolve()), "--scenario"],
                cwd=Path(__file__).resolve().parent, env=env,
                capture_output=True, encoding="utf-8", timeout=80,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


def scenario():
    from concurrent.futures import ThreadPoolExecutor
    from datetime import timedelta
    from urllib.parse import parse_qs, urlsplit

    from argon2 import PasswordHasher
    from fastapi.testclient import TestClient

    import main

    now = main.local_now().replace(second=0, microsecond=0)

    def visit(client, path, status=200):
        response = client.get(path)
        assert response.status_code == status, (path, response.status_code, response.text[:300])
        return response

    def insert_train(conn, number, from_city, to_city, departure, price=7000, capacity=2):
        return conn.execute("""
            INSERT INTO trains
                (train_number, departure_city, arrival_city, departure_time, arrival_time,
                 train_date, carriage_type, price, available_seats)
            VALUES (?, ?, ?, ?, ?, ?, 'Купе', ?, ?)
        """, (number, from_city, to_city, departure.strftime("%H:%M"),
              (departure + timedelta(hours=1)).strftime("%H:%M"),
              departure.date().isoformat(), price, capacity)).lastrowid

    def register(client, email):
        credentials = {"email": email, "password": "test-pass-820"}
        response = client.post("/register", data=dict(credentials, full_name="Test Account",
                               phone="+77000000000", confirm_password=credentials["password"]))
        assert response.status_code == 303, response.text
        return credentials

    def payload(train, seats="1", outbound=""):
        fields = ["Test Passenger"] * len(seats.split(","))
        return {"train_id": train, "seat_number": seats, "full_name": fields,
                "iin": ["000000000000"] * len(fields), "phone": ["+77000000000"] * len(fields),
                "email": ["test@railway.invalid"] * len(fields), "outbound": outbound}

    with closing(sqlite3.connect(os.environ["RAILWAY_DB_PATH"])) as conn, conn:
        departing = now + timedelta(hours=22)
        returning = now + timedelta(days=2)
        outbound_train = insert_train(conn, "TEST1", "Астана", "Қызылорда", departing)
        return_train = insert_train(conn, "TEST2", "Қызылорда", "Астана", returning, price=8000)
        contest_train = insert_train(conn, "TEST3", "Қызылорда", "Алматы", returning, capacity=1)
        conn.execute("""INSERT INTO users(full_name,email,phone,password_hash,role)
                     VALUES ('Test Admin','admin@railway.invalid','+77000000000',?,'admin')""",
                     (PasswordHasher().hash("test-admin-820"),))

    with TestClient(main.app, follow_redirects=False) as user, \
         TestClient(main.app, follow_redirects=False) as stranger, \
         TestClient(main.app, follow_redirects=False) as admin:

        visit(user, "/login")
        assert user.post("/login", data={"email": "missing@railway.invalid", "password": "wrong"}).status_code == 401
        login = register(user, "user@railway.invalid")
        register(stranger, "second@railway.invalid")
        assert user.post("/logout").status_code == 303
        visit(user, "/profile", 303)
        assert user.post("/login", data=login).status_code == 303
        visit(user, "/profile")
        visit(user, "/profile/edit")
        visit(user, "/profile/change-password")
        assert user.post("/profile/edit", data={"full_name": "Updated Passenger", "email": login["email"],
                                                "phone": "+77000000000"}).status_code == 303
        assert "Updated Passenger" in visit(user, "/profile").text

        assert "Қызылорда" in visit(user, "/").text
        assert user.post("/language", data={"lang": "ru", "next_page": "/profile"}).status_code == 303
        assert 'lang="ru"' in visit(user, "/profile").text
        assert "Личный кабинет" in visit(user, "/").text
        assert user.post("/language", data={"lang": "kk"}, headers={"origin": "https://example.invalid"}).status_code == 403
        assert user.post("/login", data={}).status_code == 422
        visit(user, "/missing", 404)
        visit(user, "/trains?from_city=Астана&to_city=Астана", 400)
        query = (f"/trains?from_city=Астана&to_city=Қызылорда&date={departing.date()}"
                 f"&trip=round_trip&return_date={returning.date()}&passengers=2&carriage=Купе&sort=price")
        assert "TEST1" in visit(user, query).text
        visit(user, f"/seats/{outbound_train}?passengers=2")
        change = visit(user, f"/booking/{outbound_train}?seat=1,2&return_date={returning.date()}", 303)
        direction = parse_qs(urlsplit(change.headers["location"]).query)
        outbound = direction["outbound"][0]
        assert "TEST2" in visit(user, change.headers["location"]).text
        checkout_form = visit(user, f"/booking/{return_train}?seat=1,2&outbound={outbound}")
        assert checkout_form.text.count('name="iin"') == 2
        response = user.post("/book", data=payload(return_train, "1,2", outbound))
        assert response.status_code == 303, response.text
        checkout = response.headers["location"]
        assert "30000" in visit(user, checkout).text
        visit(stranger, checkout, 404)
        assert stranger.post("/book", data=payload(outbound_train)).status_code == 409
        assert user.post(checkout, data={"card": "demo-declined"}).status_code == 303
        assert "Платёж отклонён" in visit(user, checkout).text
        for _ in range(2):
            assert user.post(checkout, data={"card": "demo-approved"}).status_code == 303
        with closing(sqlite3.connect(os.environ["RAILWAY_DB_PATH"])) as conn, conn:
            rows = conn.execute("SELECT id, qr_token FROM bookings WHERE train_id = ? ORDER BY id",
                                (outbound_train,)).fetchall()
            assert conn.execute("SELECT COUNT(*) FROM payments WHERE status='succeeded'").fetchone()[0] == 1
        ticket, qr_token = rows[0]
        visit(user, "/my-tickets")
        assert visit(user, f"/ticket/{ticket}/qr").content.startswith(b"\x89PNG")
        visit(stranger, f"/ticket/{ticket}", 404)
        visit(stranger, f"/ticket/{ticket}/qr", 404)
        verified = visit(stranger, f"/verify/{qr_token}")
        assert "TEST1" in verified.text and "000000000000" not in verified.text

        assert main.save_departure_reminders(now) == 2
        assert main.save_departure_reminders(now) == 0
        reminders = visit(user, "/api/my-reminders").json()
        assert reminders["unread"] == 2
        reminder = reminders["reminders"][0]["id"]
        assert stranger.post(f"/api/my-reminders/{reminder}/read").status_code == 404
        assert user.post(f"/api/my-reminders/{reminder}/read").status_code == 200
        assert visit(user, "/api/my-reminders").json()["unread"] == 1
        assert user.post(f"/ticket/{ticket}/cancel").status_code == 303
        assert main.save_departure_reminders(departing - timedelta(minutes=55)) == 1
        updated = visit(user, "/api/my-reminders").json()["reminders"]
        assert len([item for item in updated if item["reminder_type"] == "1_hour"]) == 1
        assert any(item["booking_id"] == ticket and not item["active"] for item in updated)
        visit(user, "/notifications")
        visit(user, "/sw.js")
        visit(user, "/static/js/notifications.js")

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda client: client.post("/book", data=payload(contest_train)).status_code,
                                    (user, stranger)))
        assert sorted(results) == [303, 409], results

        visit(user, "/admin", 403)
        assert admin.post("/login", data={"email": "ADMIN@railway.invalid",
                                         "password": "test-admin-820"}).status_code == 303
        for section in ("/admin", "/admin/trains", "/admin/bookings", "/admin/users",
                        f"/admin/trains/{return_train}/edit"):
            visit(admin, section)
        assert admin.post(f"/admin/trains/{return_train}/delete").status_code == 303
        visit(user, f"/seats/{return_train}", 404)

        train_form = {"train_number": "TEST4", "departure_city": "Астана", "arrival_city": "Алматы",
                      "train_date": str(returning.date()), "departure_time": "12:00", "arrival_time": "18:30",
                      "carriage_type": "Купе", "price": "5000", "available_seats": "40"}
        assert admin.post("/admin/trains/add", data=train_form).status_code == 303
        with closing(sqlite3.connect(os.environ["RAILWAY_DB_PATH"])) as conn:
            updated_id = conn.execute("SELECT id FROM trains WHERE train_number = 'TEST4'").fetchone()[0]
        assert admin.post(f"/admin/trains/{updated_id}/edit", data=dict(train_form, price="5500")).status_code == 303
        assert admin.post(f"/admin/trains/{contest_train}/edit", data=train_form).status_code == 409
        assert admin.post("/language", data={"lang": "ru", "next_page": "/admin"}).status_code == 303
        assert "Панель управления" in visit(admin, "/admin").text

        # Stub the external transports. Registration, preference and delivery state remain real.
        settings = {
            "RAILWAY_VAPID_PUBLIC_KEY": "test-public",
            "RAILWAY_VAPID_PRIVATE_KEY": "test-private",
            "RAILWAY_VAPID_SUBJECT": "mailto:test@railway.invalid",
            "RAILWAY_SMTP_HOST": "smtp.railway.invalid",
            "RAILWAY_SMTP_FROM": "test@railway.invalid",
        }
        with patch.dict(os.environ, settings), \
             patch("notification_delivery.webpush") as push, \
             patch("notification_delivery.send_email") as send_email:
            key = base64.urlsafe_b64encode(b"\x04" + b"\x01" * 64).decode().rstrip("=")
            auth = base64.urlsafe_b64encode(b"\x01" * 16).decode().rstrip("=")
            subscription = {"endpoint": "https://fcm.googleapis.com/test-only",
                            "keys": {"p256dh": key, "auth": auth}}
            assert user.post("/api/push/subscription", json=subscription).status_code == 200
            with closing(sqlite3.connect(os.environ["RAILWAY_DB_PATH"])) as conn, conn:
                notice_train = insert_train(conn, "TEST5", "Астана", "Қызылорда", now + timedelta(hours=20))
            order = user.post("/book", data=payload(notice_train))
            assert order.status_code == 303, order.text
            assert user.post(order.headers["location"], data={"card": "demo-approved"}).status_code == 303
            assert main.save_departure_reminders(now) == 1
            for _ in range(2):
                main.deliver_reminders(main.format_reminder, main.local_now, main.departure_at)
            assert push.call_count == 1 and send_email.call_count == 1
            assert "До отправления" in json.loads(push.call_args.kwargs["data"])["body"]
            assert user.post("/logout").status_code == 303
            with closing(sqlite3.connect(os.environ["RAILWAY_DB_PATH"])) as conn:
                assert conn.execute("SELECT COUNT(*) FROM push_subscriptions").fetchone()[0] == 0


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "--scenario":
        scenario()
    else:
        unittest.main()


