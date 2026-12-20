
import os
import sqlite3
from contextlib import closing
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DB_NAME = Path(os.environ.get("RAILWAY_DB_PATH", BASE_DIR / "train.db"))

def get_connection():
    conn = sqlite3.connect(DB_NAME, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS trains (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            train_number TEXT NOT NULL,
            departure_city TEXT NOT NULL,
            arrival_city TEXT NOT NULL,
            departure_time TEXT NOT NULL,
            arrival_time TEXT NOT NULL,
            train_date TEXT NOT NULL,
            carriage_type TEXT NOT NULL,
            price INTEGER NOT NULL,
            available_seats INTEGER NOT NULL
        )
    """)

    cursor.execute("SELECT COUNT(*) FROM trains")
    count = cursor.fetchone()[0]

    if count == 0:
        trains = [
            ("001", "Астана", "Алматы",
             "08:30", "22:00", "2026-11-20",
             "Купе", 12500, 20),

            ("002", "Астана", "Алматы",
             "10:00", "23:30", "2026-11-20",
             "Плацкарт", 8500, 35),

            ("003", "Алматы", "Шымкент",
             "09:00", "20:00", "2026-11-21",
             "Купе", 9500, 18),

            ("004", "Көкшетау", "Астана",
             "07:00", "11:00", "2026-11-20",
             "Отыратын орын", 3500, 40)
        ]

        cursor.executemany("""
            INSERT INTO trains (
                train_number,
                departure_city,
                arrival_city,
                departure_time,
                arrival_time,
                train_date,
                carriage_type,
                price,
                available_seats
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, trains)

    conn.commit()
    conn.close()


def search_trains(from_city, to_city, date, carriage="", sort="departure"):
    ordering = {
        "departure": "train_date, departure_time, id",
        "price": "price, train_date, departure_time, id",
        "seats": "free_seats DESC, train_date, departure_time, id",
    }
    with closing(get_connection()) as conn:
        return conn.execute(f"""
            SELECT t.*, t.available_seats - (
                SELECT COUNT(*) FROM bookings b
                WHERE b.train_id = t.id AND b.status = 'confirmed'
            ) AS free_seats
            FROM trains t
            WHERE archived = 0
              AND (? = '' OR departure_city = ?)
              AND (? = '' OR arrival_city = ?)
              AND (? = '' OR train_date = ?)
              AND (? = '' OR carriage_type = ?)
            ORDER BY {ordering[sort]}
        """, (from_city, from_city, to_city, to_city, date, date,
              carriage, carriage)).fetchall()


if __name__ == "__main__":
    init_db()
    print("Railway Pro дерекқоры дайын!")

def init_bookings():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS bookings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            train_id INTEGER NOT NULL,
            seat_number INTEGER NOT NULL,
            full_name TEXT NOT NULL,
            iin TEXT NOT NULL,
            phone TEXT NOT NULL,
            email TEXT NOT NULL,
            booking_date TEXT DEFAULT CURRENT_TIMESTAMP,
            status TEXT DEFAULT 'confirmed',
            FOREIGN KEY (train_id) REFERENCES trains(id)
        )
    """)

    cursor.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS
        unique_active_train_seat
        ON bookings(train_id, seat_number)
        WHERE status = 'confirmed'
    """)

    conn.commit()
    conn.close()

def init_users():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            phone TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS user_sessions (
            token_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            expires_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # Брондауларды пайдаланушы аккаунтымен байланыстыру
    columns = [
        row[1]
        for row in cursor.execute(
            "PRAGMA table_info(bookings)"
        ).fetchall()
    ]

    if "user_id" not in columns:
        cursor.execute(
            "ALTER TABLE bookings ADD COLUMN user_id INTEGER"
        )

    conn.commit()
    conn.close()



def migrate():
    with closing(get_connection()) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        fields = {
            "users": {"language": "TEXT NOT NULL DEFAULT 'kk'"},
            "trains": {"archived": "INTEGER NOT NULL DEFAULT 0"},
            "bookings": {"fare": "INTEGER", "qr_token": "TEXT",
                         "checkout": "TEXT"},
            "departure_reminders": {"read_at": "TEXT"},
        }
        for table, columns in fields.items():
            existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
            for name, definition in columns.items():
                if name not in existing:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")
        conn.execute("""
            UPDATE bookings SET fare = (SELECT price FROM trains WHERE id = bookings.train_id)
            WHERE fare IS NULL AND EXISTS (SELECT 1 FROM trains WHERE id = bookings.train_id)
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS payments (
                id INTEGER PRIMARY KEY, checkout TEXT NOT NULL,
                user_id INTEGER NOT NULL REFERENCES users(id),
                amount INTEGER NOT NULL CHECK (amount > 0),
                status TEXT NOT NULL CHECK (status IN ('succeeded', 'failed')),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS paid_checkout
            ON payments(checkout) WHERE status = 'succeeded'
        """)
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS ticket_qr_token ON bookings(qr_token)")
        conn.execute("CREATE INDEX IF NOT EXISTS bookings_user ON bookings(user_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS bookings_checkout ON bookings(checkout)")
        conn.execute("CREATE INDEX IF NOT EXISTS reminders_user ON departure_reminders(user_id, read_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS trains_route ON trains(departure_city, arrival_city, train_date)")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS push_subscriptions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id), endpoint TEXT NOT NULL UNIQUE,
                p256dh TEXT NOT NULL, auth TEXT NOT NULL, language TEXT NOT NULL, session_hash TEXT
            )
        """)
        if "session_hash" not in {row[1] for row in conn.execute("PRAGMA table_info(push_subscriptions)")}:
            conn.execute("ALTER TABLE push_subscriptions ADD COLUMN session_hash TEXT")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS reminder_deliveries (
                reminder_id INTEGER NOT NULL REFERENCES departure_reminders(id),
                channel TEXT NOT NULL, destination INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'queued',
                PRIMARY KEY (reminder_id, channel, destination)
            )
        """)
