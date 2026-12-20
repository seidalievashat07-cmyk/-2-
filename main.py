
import io
import sqlite3
import os
import re
import asyncio
import logging
import json
from contextlib import asynccontextmanager, closing
from urllib.parse import urlencode
from notification_delivery import push_config, email_config, valid_subscription, deliver_reminders
import secrets
import hashlib
import hmac
import base64

from datetime import date as calendar_date, datetime, timedelta, timezone

import qrcode
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError

from fastapi import FastAPI, Request, Query, Form, HTTPException
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from fastapi.responses import (
    HTMLResponse,
    RedirectResponse,
    StreamingResponse, JSONResponse, FileResponse
)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from database import (
    init_db,
    init_bookings,
    init_users,
    search_trains, get_connection, BASE_DIR, migrate
)


# =====================================
# RAILWAY PRO
# =====================================

@asynccontextmanager
async def lifespan(app):
    task = asyncio.create_task(reminder_worker())
    try:
        yield
    finally:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


app = FastAPI(title="Railway Pro", lifespan=lifespan)

app.mount(
    "/static",
    StaticFiles(directory=BASE_DIR / "static"),
    name="static"
)

RU = json.loads((BASE_DIR / "translations.json").read_text(encoding="utf-8"))


def get_language(request):
    chosen = request.cookies.get("railway_language")
    if chosen in ("ru", "kk"):
        return chosen
    user = get_current_user(request)
    return user["language"] if user else "kk"


def translate(message, lang):
    if lang == "ru":
        return RU.get(message, message)
    return message


def template_language(request):
    lang = get_language(request)
    return {"lang": lang, "tr": lambda message: translate(message, lang)}


templates = Jinja2Templates(directory=BASE_DIR / "templates", context_processors=[template_language])


def safe_page(path):
    if not path.startswith("/") or path.startswith("//") or "\\" in path or re.search(r"[\x00-\x20]", path):
        return "/"
    return path


@app.post("/language")
def set_language(request: Request, lang: str = Form(...), next_page: str = Form("/")):
    lang = "ru" if lang == "ru" else "kk"
    user = get_current_user(request)
    if user:
        with closing(get_connection()) as conn, conn:
            conn.execute("UPDATE users SET language = ? WHERE id = ?", (lang, user["id"]))
            conn.execute("UPDATE push_subscriptions SET language = ? WHERE user_id = ?", (lang, user["id"]))
    target = safe_page(next_page)
    if target.startswith("/api/") or target in ("/language", "/book", "/logout"):
        target = "/"
    response = RedirectResponse(target, status_code=303)
    response.set_cookie("railway_language", lang, max_age=31536000, httponly=True, samesite="lax",
                        secure=os.getenv("RAILWAY_SECURE_COOKIE") == "1")
    return response


def error_response(request, status, message):
    detail = translate(message, get_language(request))
    if request.url.path.startswith("/api/"):
        return JSONResponse({"detail": detail}, status_code=status)
    return templates.TemplateResponse(
        request=request, name="error.html", context={"status": status, "detail": detail},
        status_code=status,
    )


@app.exception_handler(StarletteHTTPException)
async def handle_http_error(request, exc):
    default = "Бет табылмады" if exc.status_code == 404 else "Сұрау орындалмады"
    return error_response(request, exc.status_code, exc.detail if exc.detail != "Not Found" and exc.detail != "Method Not Allowed" else default)


@app.exception_handler(RequestValidationError)
async def handle_validation_error(request, exc):
    return error_response(request, 422, "Мәліметтерді тексеріңіз")


@app.exception_handler(sqlite3.OperationalError)
async def handle_database_error(request, exc):
    if "locked" in str(exc).lower() or "busy" in str(exc).lower():
        return error_response(request, 503, "Дерекқор бос емес. Қайталап көріңіз.")
    logging.getLogger(__name__).error("Database operation failed", exc_info=exc)
    return error_response(request, 500, "Сұрау орындалмады")


@app.middleware("http")
async def protect_forms(request, call_next):
    if request.method in {"POST", "PATCH", "PUT", "DELETE"}:
        origin = request.headers.get("origin")
        same_origin = f"{request.url.scheme}://{request.url.netloc}"
        if request.headers.get("sec-fetch-site") == "cross-site" or (origin and origin != same_origin):
            return error_response(request, 403, "Сұрауға рұқсат жоқ")
    response = await call_next(request)
    if request.cookies.get("railway_session") and not request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "private, no-store"
    return response


init_db()
init_bookings()
init_users()


# =====================================
# ҚҰПИЯСӨЗ ҚАУІПСІЗДІГІ — PBKDF2
# =====================================

def hash_password(password):
    salt = secrets.token_bytes(16)
    iterations = 600000

    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations
    )

    return "pbkdf2_sha256${}${}${}".format(
        iterations,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(digest).decode("ascii")
    )


def verify_password(password, stored_hash):
    if stored_hash.startswith("$argon2"):
        try:
            return PasswordHasher().verify(stored_hash, password)
        except (VerificationError, InvalidHashError):
            return False

    try:
        algorithm, count, salt, digest = stored_hash.split("$")

        if algorithm != "pbkdf2_sha256":
            return False

        iterations = int(count)

        if not 100000 <= iterations <= 2000000:
            return False

        salt_bytes = base64.b64decode(salt, validate=True)
        expected = base64.b64decode(digest, validate=True)

        if len(salt_bytes) != 16 or len(expected) != 32:
            return False

        actual = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt_bytes,
            iterations
        )

        return hmac.compare_digest(actual, expected)

    except (ValueError, TypeError):
        return False


# =====================================
# ДЕРЕКҚОР
# =====================================

KAZAKHSTAN = timezone(timedelta(hours=5), "UTC+05")

def local_now():
    return datetime.now(KAZAKHSTAN)

def departure_at(train):
    return datetime.fromisoformat(
        f"{train['train_date']}T{train['departure_time']}"
    ).replace(tzinfo=KAZAKHSTAN)

def valid_email(email):
    return len(email) <= 254 and bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email))

def valid_phone(phone):
    return bool(re.fullmatch(r"\+?[0-9 ()-]{7,30}", phone)) and (
        7 <= sum(char.isdigit() for char in phone) <= 15
    )


# =====================================
# СЕССИЯЛАР
# =====================================

def hash_session_token(token):
    return hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()


def create_user_session(user_id):
    token = secrets.token_urlsafe(32)

    expires = (
        datetime.now(timezone.utc)
        + timedelta(days=7)
    )

    conn = get_connection()

    try:
        conn.execute(
            """
            INSERT INTO user_sessions
            (token_hash, user_id, expires_at)
            VALUES (?, ?, ?)
            """,
            (
                hash_session_token(token),
                user_id,
                expires.isoformat()
            )
        )
        conn.commit()
    finally:
        conn.close()

    return token


def get_current_user(request):
    token = request.cookies.get("railway_session")

    if not token:
        return None

    conn = get_connection()

    try:
        user = conn.execute(
            """
            SELECT u.id, u.full_name, u.email, u.role, u.language
            FROM users u
            JOIN user_sessions s ON s.user_id = u.id
            WHERE s.token_hash = ?
              AND s.expires_at > ?
            """,
            (
                hash_session_token(token),
                datetime.now(timezone.utc).isoformat()
            )
        ).fetchone()
    finally:
        conn.close()

    return dict(user) if user else None


def login_response(user_id, next_page="/"):
    token = create_user_session(user_id)

    response = RedirectResponse(
        url=safe_page(next_page),
        status_code=303
    )

    response.set_cookie(
        key="railway_session",
        value=token,
        httponly=True,
        secure=os.getenv("RAILWAY_SECURE_COOKIE") == "1",
        samesite="lax",
        max_age=604800,
        path="/"
    )

    return response


def require_user(request):
    user = get_current_user(request)

    if user is None:
        return None

    return user


# =====================================
# БАСТЫ БЕТ
# =====================================

@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    with closing(get_connection()) as conn:
        cities = [row[0] for row in conn.execute("""
            SELECT departure_city FROM trains UNION SELECT arrival_city FROM trains
            ORDER BY 1
        """)]
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "user": get_current_user(request), "cities": cities, "today": local_now().date()
        }
    )


# =====================================
# ПОЙЫЗ ІЗДЕУ
# =====================================

@app.get("/trains", response_class=HTMLResponse)
def trains(
    request: Request,
    from_city: str = "", to_city: str = "", date: str = "",
    passengers: int = Query(1, ge=1, le=4),
    trip: str = "one_way", return_date: str = "", carriage: str = "",
    sort: str = "departure", outbound: str = "",
):
    if from_city and from_city.casefold() == to_city.casefold():
        raise HTTPException(400, "Қалалар бірдей болмауы керек")
    if sort not in ("departure", "price", "seats") or trip not in ("one_way", "round_trip"):
        raise HTTPException(400, "Іздеу параметрлері дұрыс емес")
    try:
        outbound_day = calendar_date.fromisoformat(date) if date else local_now().date()
        if trip == "round_trip" and calendar_date.fromisoformat(return_date) < outbound_day:
            raise ValueError
    except ValueError:
        raise HTTPException(400, "Күн немесе уақыт дұрыс емес")

    selection = {"passengers": passengers}
    if trip == "round_trip":
        selection["return_date"] = return_date
    if outbound:
        selection["outbound"] = outbound

    now = local_now()
    if outbound:
        with closing(get_connection()) as conn:
            first, selected = load_outbound(conn, outbound)
        if (first["departure_city"] != to_city or first["arrival_city"] != from_city
                or len(selected) != passengers):
            raise HTTPException(400, "Қайту бағыты немесе уақыты дұрыс емес")
        now = max(now, arrival_at(first))

    results = []
    for row in search_trains(from_city, to_city, date, carriage, sort):
        departure = departure_at(row)
        if (outbound and departure < now) or (not date and departure <= now):
            continue
        results.append(dict(row, bookable=row["free_seats"] >= passengers and departure > local_now()))
    return templates.TemplateResponse(
        request=request, name="trains.html",
        context={"trains": results, "from_city": from_city, "to_city": to_city, "date": date,
                 "selection": urlencode(selection), "passengers": passengers,
                 "carriage": carriage, "sort": sort, "trip": trip,
                 "return_date": return_date, "outbound": outbound,
                 "user": get_current_user(request)},
    )


# =====================================
# ОРЫН ТАҢДАУ
# =====================================

@app.get("/seats/{train_id}", response_class=HTMLResponse)
def seats(
    request: Request, train_id: int, passengers: int = Query(1, ge=1, le=4),
    return_date: str = "", outbound: str = "",
):
    conn = get_connection()

    try:
        train = conn.execute(
            "SELECT * FROM trains WHERE id = ? AND archived = 0",
            (train_id,)
        ).fetchone()

        if train is None:
            raise HTTPException(
                status_code=404,
                detail="Пойыз табылмады"
            )

        if departure_at(train) <= local_now():
            raise HTTPException(400, "Пойыз жөнеліп кетті")

        booked = conn.execute(
            """
            SELECT seat_number
            FROM bookings
            WHERE train_id = ?
              AND status = 'confirmed'
            """,
            (train_id,)
        ).fetchall()

        booked_seats = [
            row["seat_number"] for row in booked
        ]
    finally:
        conn.close()

    return templates.TemplateResponse(
        request=request,
        name="seats.html",
        context={
            "train": dict(train),
            "booked_seats": booked_seats, "passengers": passengers,
            "return_date": return_date, "outbound": outbound,
            "user": get_current_user(request)
        }
    )


# =====================================
# БРОНДАУ БЕТІ
# =====================================

def parse_seats(selection):
    if not re.fullmatch(r"[0-9]{1,3}(,[0-9]{1,3}){0,3}", selection):
        raise HTTPException(400, "Орын дұрыс емес")
    seats = [int(number) for number in selection.split(",")]
    if len(seats) != len(set(seats)):
        raise HTTPException(400, "Орын дұрыс емес")
    return seats


def load_journey(conn, train_id, selection):
    seats = parse_seats(selection)
    train = conn.execute("SELECT * FROM trains WHERE id = ? AND archived = 0", (train_id,)).fetchone()
    if train is None:
        raise HTTPException(404, "Пойыз табылмады")
    if departure_at(train) <= local_now():
        raise HTTPException(400, "Пойыз жөнеліп кетті")
    for seat in seats:
        if not 1 <= seat <= train["available_seats"]:
            raise HTTPException(400, "Орын дұрыс емес")
        if conn.execute("""
            SELECT 1 FROM bookings
            WHERE train_id = ? AND seat_number = ? AND status = 'confirmed'
        """, (train_id, seat)).fetchone():
            raise HTTPException(409, "Бұл орын брондалған")
    return dict(train), seats


def load_outbound(conn, outbound):
    number, sep, seats = outbound.partition(":")
    if not sep or not re.fullmatch(r"[0-9]{1,18}", number):
        raise HTTPException(400, "Іздеу параметрлері дұрыс емес")
    return load_journey(conn, int(number), seats)


def arrival_at(train):
    arrival = datetime.fromisoformat(f"{train['train_date']}T{train['arrival_time']}").replace(tzinfo=KAZAKHSTAN)
    if arrival < departure_at(train):
        arrival += timedelta(days=1)
    return arrival


def load_itinerary(conn, train_id, selection, outbound):
    journey = load_journey(conn, train_id, selection)
    if not outbound:
        return [journey]
    first, first_seats = load_outbound(conn, outbound)
    second, second_seats = journey
    if (first["departure_city"] != second["arrival_city"]
        or first["arrival_city"] != second["departure_city"]
        or departure_at(second) < arrival_at(first) or len(first_seats) != len(second_seats)):
        raise HTTPException(400, "Қайту бағыты немесе уақыты дұрыс емес")
    return [(first, first_seats), journey]


@app.get("/booking/{train_id}", response_class=HTMLResponse)
def booking_page(request: Request, train_id: int, seat: str = Query(...),
                 return_date: str = "", outbound: str = ""):
    user = require_user(request)
    if user is None:
        next_page = request.url.path + "?" + request.url.query
        return RedirectResponse("/login?" + urlencode({"next_page": next_page}), status_code=303)
    with closing(get_connection()) as conn:
        itinerary = load_itinerary(conn, train_id, seat, outbound)
    if return_date and not outbound:
        train, seats = itinerary[0]
        try:
            if calendar_date.fromisoformat(return_date) < arrival_at(train).date():
                raise ValueError
        except ValueError:
            raise HTTPException(400, "Қайту бағыты немесе уақыты дұрыс емес")
        query = urlencode({"from_city": train["arrival_city"], "to_city": train["departure_city"],
                           "date": return_date, "passengers": len(seats),
                           "outbound": f"{train_id}:{seat}"})
        return RedirectResponse(f"/trains?{query}", status_code=303)
    return templates.TemplateResponse(
        request=request, name="booking.html",
        context={"itinerary": itinerary, "train_id": train_id, "selection": seat,
                 "outbound": outbound, "seats": itinerary[0][1], "user": user,
                 "total": sum(train["price"] * len(seats) for train, seats in itinerary)},
    )


@app.post("/book")
def create_booking(
    request: Request,
    train_id: int = Form(...), seat_number: str = Form(...),
    full_name: list[str] = Form(...), iin: list[str] = Form(...),
    phone: list[str] = Form(...), email: list[str] = Form(...),
    outbound: str = Form(""),
):
    user = require_user(request)
    if user is None:
        return RedirectResponse("/login", status_code=303)

    passengers = [tuple(value.strip() for value in row) for row in zip(full_name, iin, phone, email)]
    if not 1 <= len(passengers) <= 4 or len({len(full_name), len(iin), len(phone), len(email)}) != 1:
        raise HTTPException(400, "Жолаушы мәліметтері дұрыс емес")
    for name, identifier, number, address in passengers:
        if not 3 <= len(name) <= 120:
            raise HTTPException(400, "Аты-жөні дұрыс емес")
        if not re.fullmatch(r"[0-9]{12}", identifier):
            raise HTTPException(400, "ЖСН 12 сан болуы керек")
        if not valid_phone(number) or not valid_email(address):
            raise HTTPException(400, "Жолаушы мәліметтері дұрыс емес")

    checkout = secrets.token_urlsafe(24)
    try:
        with closing(get_connection()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            expire_unpaid(conn)
            itinerary = load_itinerary(conn, train_id, seat_number, outbound)
            if len(itinerary[0][1]) != len(passengers):
                raise HTTPException(400, "Жолаушы мәліметтері дұрыс емес")
            for train, seats in itinerary:
                conn.executemany("""
                    INSERT INTO bookings
                    (train_id, seat_number, full_name, iin, phone, email, user_id, status, fare, checkout, qr_token)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 'confirmed', ?, ?, ?)
                """, [(train["id"], seat, *passenger, user["id"], train["price"],
                       checkout, secrets.token_urlsafe(24))
                      for seat, passenger in zip(seats, passengers)])
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Бұл орын брондалған")
    return RedirectResponse(f"/payment/{checkout}", status_code=303)


def expire_unpaid(conn):
    conn.execute("""
        UPDATE bookings SET status = 'cancelled'
        WHERE status = 'confirmed' AND checkout IS NOT NULL
          AND julianday(booking_date) <= julianday('now', '-15 minutes')
          AND NOT EXISTS (
            SELECT 1 FROM payments p WHERE p.checkout = bookings.checkout AND p.status = 'succeeded'
          )
    """)


def payment_order(conn, checkout, user_id):
    rows = conn.execute("""
        SELECT b.id, b.status, b.fare, t.train_date, t.departure_time
        FROM bookings b JOIN trains t ON t.id = b.train_id
        WHERE b.checkout = ? AND b.user_id = ? ORDER BY b.id
    """, (checkout, user_id)).fetchall()
    if not rows:
        raise HTTPException(404, "Тапсырыс табылмады")
    attempts = conn.execute("""
        SELECT amount, status, created_at FROM payments
        WHERE checkout = ? AND user_id = ? ORDER BY id DESC
    """, (checkout, user_id)).fetchall()
    return rows, attempts


@app.get("/payment/{checkout}", response_class=HTMLResponse)
def payment_page(request: Request, checkout: str):
    user = require_user(request)
    if user is None:
        return RedirectResponse("/login", status_code=303)
    with closing(get_connection()) as conn, conn:
        expire_unpaid(conn)
        rows, attempts = payment_order(conn, checkout, user["id"])
    paid = any(attempt["status"] == "succeeded" for attempt in attempts)
    return templates.TemplateResponse(
        request=request, name="payment.html",
        context={"checkout": checkout, "rows": rows, "attempts": attempts,
                 "paid": paid, "amount": sum(row["fare"] for row in rows),
                 "payable": all(row["status"] == "confirmed" and departure_at(row) > local_now() for row in rows)},
    )


@app.post("/payment/{checkout}")
def pay_demo(request: Request, checkout: str, card: str = Form(...)):
    user = require_user(request)
    if user is None:
        return RedirectResponse("/login", status_code=303)
    if card not in ("demo-approved", "demo-declined"):
        raise HTTPException(400, "Тест картасын таңдаңыз")
    with closing(get_connection()) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        expire_unpaid(conn)
        rows, attempts = payment_order(conn, checkout, user["id"])
        if not any(attempt["status"] == "succeeded" for attempt in attempts):
            if any(row["status"] != "confirmed" or departure_at(row) <= local_now() for row in rows):
                raise HTTPException(409, "Тапсырыс жабылған")
            status = "succeeded" if card == "demo-approved" else "failed"
            conn.execute("INSERT INTO payments (checkout, user_id, amount, status) VALUES (?, ?, ?, ?)",
                         (checkout, user["id"], sum(row["fare"] for row in rows), status))
    return RedirectResponse(f"/payment/{checkout}", status_code=303)


# =====================================
# БИЛЕТ ИЕСІН ТЕКСЕРУ
# =====================================

def get_owned_booking(booking_id, user_id):
    conn = get_connection()

    try:
        booking = conn.execute(
            """
            SELECT
                b.id, b.user_id, b.full_name, b.qr_token,
                b.seat_number, b.booking_date, b.status,
                t.train_number, t.departure_city,
                t.arrival_city, t.train_date,
                t.departure_time, t.arrival_time,
                t.carriage_type, COALESCE(b.fare, t.price) AS price, b.checkout,
                CASE WHEN b.checkout IS NULL THEN 'legacy'
                     WHEN EXISTS (SELECT 1 FROM payments p WHERE p.checkout = b.checkout
                                  AND p.status = 'succeeded') THEN 'succeeded'
                     ELSE 'pending' END AS payment_status
            FROM bookings b
            JOIN trains t ON t.id = b.train_id
            WHERE b.id = ? AND b.user_id = ?
            """,
            (booking_id, user_id)
        ).fetchone()
    finally:
        conn.close()

    if booking is None:
        raise HTTPException(404, "Билет табылмады")

    return dict(booking)


# =====================================
# ЭЛЕКТРОНДЫ БИЛЕТ
# =====================================

@app.get("/ticket/{booking_id}", response_class=HTMLResponse)
def ticket_page(request: Request, booking_id: int):
    user = require_user(request)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    booking = get_owned_booking(
        booking_id,
        user["id"]
    )

    return templates.TemplateResponse(
        request=request,
        name="ticket.html",
        context={
            "booking": booking,
            "can_cancel": booking["status"] == "confirmed" and departure_at(booking) > local_now(),
            "user": user
        }
    )


# =====================================
# QR КОД
# =====================================

@app.get("/ticket/{booking_id}/qr")
def ticket_qr(request: Request, booking_id: int):
    user = require_user(request)

    if user is None:
        raise HTTPException(401, "Жүйеге кіріңіз")

    booking = get_owned_booking(
        booking_id,
        user["id"]
    )

    if booking["status"] != "confirmed" or booking["payment_status"] == "pending":
        raise HTTPException(400, "Билет белсенді емес")

    token = booking["qr_token"]
    if token is None:
        with closing(get_connection()) as conn, conn:
            conn.execute("UPDATE bookings SET qr_token = ? WHERE id = ? AND qr_token IS NULL",
                         (secrets.token_urlsafe(24), booking_id))
            token = conn.execute("SELECT qr_token FROM bookings WHERE id = ?", (booking_id,)).fetchone()[0]
    img = qrcode.make(str(request.url_for("verify_ticket", token=token)))

    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    buffer.seek(0)

    return StreamingResponse(
        buffer,
        media_type="image/png", headers={"Cache-Control": "private, no-store"}
    )


@app.get("/verify/{token}", response_class=HTMLResponse)
def verify_ticket(request: Request, token: str):
    with closing(get_connection()) as conn:
        row = conn.execute("""
            SELECT b.id, b.status, t.train_number, t.train_date, t.departure_time, b.seat_number
            FROM bookings b JOIN trains t ON t.id = b.train_id
            WHERE b.qr_token = ? AND (b.checkout IS NULL OR EXISTS (
                SELECT 1 FROM payments p WHERE p.checkout = b.checkout AND p.status = 'succeeded'
            ))
        """, (token,)).fetchone()
    if row is None:
        raise HTTPException(404, "Билет табылмады")
    return templates.TemplateResponse(
        request=request, name="verify.html", context={"ticket": row},
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
    )


# =====================================
# МЕНІҢ БИЛЕТТЕРІМ
# =====================================

@app.get("/my-tickets", response_class=HTMLResponse)
def my_tickets(request: Request):
    user = require_user(request)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    conn = get_connection()

    try:
        bookings = conn.execute(
            """
            SELECT
                b.id, b.full_name, b.seat_number,
                b.booking_date, b.status,
                t.train_number, t.departure_city,
                t.arrival_city, t.train_date,
                t.departure_time, t.arrival_time,
                t.carriage_type, COALESCE(b.fare, t.price) AS price, b.checkout,
                CASE WHEN b.checkout IS NULL THEN 'legacy'
                     WHEN EXISTS (SELECT 1 FROM payments p WHERE p.checkout = b.checkout
                                  AND p.status = 'succeeded') THEN 'succeeded'
                     ELSE 'pending' END AS payment_status
            FROM bookings b
            JOIN trains t ON t.id = b.train_id
            WHERE b.user_id = ?
            ORDER BY b.booking_date DESC
            """,
            (user["id"],)
        ).fetchall()
    finally:
        conn.close()

    return templates.TemplateResponse(
        request=request,
        name="my_tickets.html",
        context={
            "bookings": [dict(b) for b in bookings],
            "user": user
        }
    )


# =====================================
# ТІРКЕЛУ
# =====================================

@app.get("/register", response_class=HTMLResponse)
def register_page(request: Request, next_page: str = "/"):
    return templates.TemplateResponse(
        request=request,
        name="register.html", context={"next_page": safe_page(next_page)}
    )


@app.post("/register")
def register_user(
    next_page: str = Form("/"),
    full_name: str = Form(...),
    email: str = Form(...),
    phone: str = Form(...),
    password: str = Form(...),
    confirm_password: str = Form(...)
):
    full_name = full_name.strip()
    email = email.strip().lower()
    phone = phone.strip()

    if not 3 <= len(full_name) <= 120:
        raise HTTPException(400, "Аты-жөні тым қысқа")

    if not valid_email(email):
        raise HTTPException(400, "Email дұрыс емес")

    if not 8 <= len(password) <= 128:
        raise HTTPException(400, "Құпиясөз 8–128 таңба болуы керек")

    if password != confirm_password:
        raise HTTPException(400, "Құпиясөздер сәйкес келмейді")

    if not valid_phone(phone):
        raise HTTPException(400, "Телефон дұрыс емес")

    password_hash = hash_password(password)

    conn = get_connection()

    try:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT 1 FROM users WHERE email = ? COLLATE NOCASE", (email,)).fetchone():
            raise HTTPException(409, "Email бұрын тіркелген")
        cursor = conn.execute(
            """
            INSERT INTO users
            (full_name, email, phone, password_hash, role)
            VALUES (?, ?, ?, ?, 'user')
            """,
            (full_name, email, phone, password_hash)
        )

        user_id = cursor.lastrowid
        conn.commit()

    except sqlite3.IntegrityError:
        conn.rollback()
        raise HTTPException(409, "Email бұрын тіркелген")

    finally:
        conn.close()

    return login_response(user_id, next_page)


# =====================================
# ЖҮЙЕГЕ КІРУ
# =====================================

@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, next_page: str = "/"):
    return templates.TemplateResponse(
        request=request,
        name="login.html", context={"next_page": safe_page(next_page)}
    )


@app.post("/login")
def login_user(
    request: Request,
    email: str = Form(...),
    password: str = Form(...), next_page: str = Form("/")
):
    email = email.strip().lower()

    conn = get_connection()

    try:
        user = conn.execute(
            "SELECT id, password_hash FROM users WHERE email = ? COLLATE NOCASE ORDER BY email = ? DESC LIMIT 1",
            (email, email)
        ).fetchone()
    finally:
        conn.close()

    if user is None or not 1 <= len(password) <= 128 or not verify_password(
        password, user["password_hash"]
    ):
        return templates.TemplateResponse(request=request, name="login.html",
                                          context={"login_error": True, "email": email, "next_page": safe_page(next_page)},
                                          status_code=401)

    if user["password_hash"].startswith("$argon2"):
        with closing(get_connection()) as conn, conn:
            conn.execute("UPDATE users SET password_hash = ? WHERE id = ? AND password_hash = ?",
                         (hash_password(password), user["id"], user["password_hash"]))
    return login_response(user["id"], next_page)


# =====================================
# ЖҮЙЕДЕН ШЫҒУ
# =====================================

@app.post("/logout")
def logout_user(request: Request):
    token = request.cookies.get("railway_session")

    if token:
        conn = get_connection()

        try:
            conn.execute(
                "DELETE FROM user_sessions WHERE token_hash = ?",
                (hash_session_token(token),)
            )
            conn.execute("DELETE FROM push_subscriptions WHERE session_hash = ?", (hash_session_token(token),))
            conn.commit()
        finally:
            conn.close()

    response = RedirectResponse(
        url="/login",
        status_code=303
    )

    response.delete_cookie("railway_session", path="/")

    return response


# =====================================
# ЖЕКЕ КАБИНЕТ
# =====================================

@app.get("/profile", response_class=HTMLResponse)
def profile_page(request: Request):
    user = require_user(request)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    conn = get_connection()

    try:
        profile = conn.execute(
            """
            SELECT id, full_name, email, phone, role
            FROM users WHERE id = ?
            """,
            (user["id"],)
        ).fetchone()
    finally:
        conn.close()

    if profile is None:
        raise HTTPException(404, "Пайдаланушы табылмады")

    return templates.TemplateResponse(
        request=request,
        name="profile.html",
        context={"user": dict(profile)}
    )


# =====================================
# ПРОФИЛЬДІ ӨЗГЕРТУ
# =====================================

@app.get("/profile/edit", response_class=HTMLResponse)
def edit_profile_page(request: Request):
    user = require_user(request)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    conn = get_connection()

    try:
        profile = conn.execute(
            """
            SELECT id, full_name, email, phone
            FROM users WHERE id = ?
            """,
            (user["id"],)
        ).fetchone()
    finally:
        conn.close()

    if profile is None:
        raise HTTPException(404, "Пайдаланушы табылмады")

    return templates.TemplateResponse(
        request=request,
        name="edit_profile.html",
        context={"user": dict(profile)}
    )


@app.post("/profile/edit")
def save_profile(
    request: Request,
    full_name: str = Form(...),
    email: str = Form(...),
    phone: str = Form(...)
):
    user = require_user(request)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    full_name = full_name.strip()
    email = email.strip().lower()
    phone = phone.strip()

    if not 3 <= len(full_name) <= 120:
        raise HTTPException(400, "Аты-жөні дұрыс емес")

    if not valid_email(email):
        raise HTTPException(400, "Email дұрыс емес")

    if not valid_phone(phone):
        raise HTTPException(400, "Телефон дұрыс емес")

    conn = get_connection()

    try:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT 1 FROM users WHERE email = ? COLLATE NOCASE AND id != ?",
                        (email, user["id"])).fetchone():
            raise HTTPException(409, "Бұл email тіркелген")
        conn.execute(
            """
            UPDATE users
            SET full_name = ?, email = ?, phone = ?
            WHERE id = ?
            """,
            (full_name, email, phone, user["id"])
        )
        conn.commit()

    except sqlite3.IntegrityError:
        conn.rollback()
        raise HTTPException(409, "Бұл email тіркелген")

    finally:
        conn.close()

    return RedirectResponse("/profile", status_code=303)


# =====================================
# ҚҰПИЯСӨЗДІ ӨЗГЕРТУ
# =====================================

@app.get(
    "/profile/change-password",
    response_class=HTMLResponse
)
def change_password_page(request: Request):
    user = require_user(request)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    return templates.TemplateResponse(
        request=request,
        name="change_password.html",
        context={"user": user}
    )


@app.post("/profile/change-password")
def change_password(
    request: Request,
    old_password: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...)
):
    user = require_user(request)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    if new_password != confirm_password:
        raise HTTPException(400, "Құпиясөздер сәйкес келмейді")

    if not 8 <= len(new_password) <= 128:
        raise HTTPException(400, "Құпиясөз 8–128 таңба болуы керек")

    conn = get_connection()

    try:
        account = conn.execute(
            "SELECT password_hash FROM users WHERE id = ?",
            (user["id"],)
        ).fetchone()

        if account is None:
            raise HTTPException(404, "Аккаунт табылмады")

        if not verify_password(
            old_password,
            account["password_hash"]
        ):
            raise HTTPException(400, "Ескі құпиясөз қате")

        if old_password == new_password:
            raise HTTPException(
                400,
                "Жаңа құпиясөз ескісінен өзгеше болуы керек"
            )

        new_hash = hash_password(new_password)

        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (new_hash, user["id"])
        )

        token = request.cookies.get("railway_session")

        conn.execute(
            """
            DELETE FROM user_sessions
            WHERE user_id = ? AND token_hash != ?
            """,
            (
                user["id"],
                hash_session_token(token) if token else ""
            )
        )

        conn.commit()

    finally:
        conn.close()

    return RedirectResponse("/profile", status_code=303)


# =====================================
# БИЛЕТТЕН БАС ТАРТУ
# =====================================

def cancel_booking(conn, booking_id):
    conn.execute("""
        UPDATE bookings SET status = 'cancelled'
        WHERE id = ? OR checkout = (
            SELECT checkout FROM bookings b WHERE b.id = ? AND NOT EXISTS (
                SELECT 1 FROM payments p WHERE p.checkout = b.checkout AND p.status = 'succeeded'
            )
        )
    """, (booking_id, booking_id))


@app.post("/ticket/{booking_id}/cancel")
def cancel_ticket(
    request: Request,
    booking_id: int
):
    user = require_user(request)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    conn = get_connection()

    try:
        conn.execute("BEGIN IMMEDIATE")

        booking = conn.execute(
            """
            SELECT b.id, b.status, b.checkout,
                   t.train_date, t.departure_time
            FROM bookings b
            JOIN trains t ON t.id = b.train_id
            WHERE b.id = ? AND b.user_id = ?
            """,
            (booking_id, user["id"])
        ).fetchone()

        if booking is None:
            raise HTTPException(404, "Билет табылмады")

        if booking["status"] != "confirmed":
            raise HTTPException(400, "Билет бұрын қайтарылған")

        if departure_at(booking) <= local_now():
            raise HTTPException(
                400,
                "Пойыз жүріп кеткен билетті қайтаруға болмайды"
            )

        cancel_booking(conn, booking_id)

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()
    return RedirectResponse("/my-tickets", status_code=303)


# =====================================
# ADMIN PANEL
# =====================================

@app.get("/admin", response_class=HTMLResponse)
def admin_dashboard(request: Request):
    user = get_current_user(request)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    if user["role"] != "admin":
        raise HTTPException(
            status_code=403,
            detail="Бұл бетке тек әкімші кіре алады"
        )

    conn = get_connection()

    try:
        total_trains = conn.execute(
            "SELECT COUNT(*) FROM trains WHERE archived = 0"
        ).fetchone()[0]

        total_bookings = conn.execute(
            "SELECT COUNT(*) FROM bookings"
        ).fetchone()[0]

        total_users = conn.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]

        total_revenue = conn.execute(
            """
            SELECT COALESCE(SUM(amount), 0) FROM payments WHERE status = 'succeeded'
            """
        ).fetchone()[0]

        recent_bookings = conn.execute(
            """
            SELECT b.id, b.full_name, b.seat_number,
                   b.status, t.train_number, COALESCE(b.fare, t.price) AS price
            FROM bookings b
            JOIN trains t ON t.id = b.train_id
            ORDER BY b.id DESC
            LIMIT 10
            """
        ).fetchall()

    finally:
        conn.close()

    return templates.TemplateResponse(
        request=request,
        name="admin.html",
        context={
            "user": user,
            "total_trains": total_trains,
            "total_bookings": total_bookings,
            "total_users": total_users,
            "total_revenue": total_revenue,
            "recent_bookings": [
                dict(b) for b in recent_bookings
            ]
        }
    )

@app.get("/notifications", response_class=HTMLResponse)
def notifications_page(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="notifications.html",
        context={
            "user": get_current_user(request)
        }
    )


# =====================================
# ADMIN — ПОЙЫЗДАР ТІЗІМІ
# =====================================

@app.get("/admin/trains", response_class=HTMLResponse)
def admin_trains(request: Request):
    user = get_current_user(request)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    if user["role"] != "admin":
        raise HTTPException(403, "Тек әкімшіге рұқсат")

    conn = get_connection()

    try:
        trains = conn.execute(
            "SELECT t.*, t.available_seats - (SELECT COUNT(*) FROM bookings b WHERE b.train_id = t.id AND b.status = 'confirmed') AS free_seats FROM trains t ORDER BY archived, train_date, departure_time"
        ).fetchall()
    finally:
        conn.close()

    return templates.TemplateResponse(
        request=request,
        name="admin_trains.html",
        context={
            "user": user,
            "trains": [dict(train) for train in trains]
        }
    )

# =====================================
# ADMIN — ЖАҢА ПОЙЫЗ ҚОСУ
# =====================================

@app.post("/admin/trains/add")
def admin_add_train(
    request: Request,
    train_number: str = Form(...),
    departure_city: str = Form(...),
    arrival_city: str = Form(...),
    train_date: str = Form(...),
    departure_time: str = Form(...),
    arrival_time: str = Form(...),
    carriage_type: str = Form(...),
    price: int = Form(...),
    available_seats: int = Form(...)
):
    user = get_current_user(request)

    if user is None:
        return RedirectResponse("/login", status_code=303)

    if user["role"] != "admin":
        raise HTTPException(403, "Тек әкімшіге рұқсат")

    train_number = train_number.strip()
    departure_city = departure_city.strip()
    arrival_city = arrival_city.strip()

    if not train_number or not departure_city or not arrival_city:
        raise HTTPException(400, "Барлық мәліметті толтырыңыз")

    if departure_city.casefold() == arrival_city.casefold():
        raise HTTPException(400, "Қалалар бірдей болмауы керек")

    try:
        datetime.strptime(train_date, "%Y-%m-%d")
        datetime.strptime(departure_time, "%H:%M")
        datetime.strptime(arrival_time, "%H:%M")
    except ValueError:
        raise HTTPException(400, "Күн немесе уақыт дұрыс емес")

    if carriage_type not in ("Купе", "Плацкарт", "Отыратын орын"):
        raise HTTPException(400, "Вагон түрі дұрыс емес")

    if price <= 0 or not 1 <= available_seats <= 200:
        raise HTTPException(400, "Баға немесе орын саны дұрыс емес")

    conn = get_connection()

    try:
        conn.execute(
            """
            INSERT INTO trains (
                train_number,
                departure_city,
                arrival_city,
                train_date,
                departure_time,
                arrival_time,
                carriage_type,
                price,
                available_seats
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                train_number,
                departure_city,
                arrival_city,
                train_date,
                departure_time,
                arrival_time,
                carriage_type,
                price,
                available_seats
            )
        )
        conn.commit()
    finally:
        conn.close()

    return RedirectResponse(
        "/admin/trains",
        status_code=303
    )

# =====================================
# ADMIN — ПОЙЫЗДЫ ӨЗГЕРТУ ЖӘНЕ ӨШІРУ
# =====================================

def require_admin(request):
    user = get_current_user(request)

    if user is None:
        raise HTTPException(401, "Алдымен жүйеге кіріңіз")

    if user["role"] != "admin":
        raise HTTPException(403, "Тек әкімшіге рұқсат")

    return user


@app.get("/admin/trains/{train_id}/edit",
         response_class=HTMLResponse)
def admin_edit_train_page(
    request: Request,
    train_id: int
):
    user = require_admin(request)
    conn = get_connection()

    try:
        train = conn.execute(
            "SELECT * FROM trains WHERE id = ?",
            (train_id,)
        ).fetchone()
        booking_count = conn.execute(
            "SELECT COUNT(*) FROM bookings WHERE train_id = ? AND status = 'confirmed'", (train_id,)
        ).fetchone()[0]
    finally:
        conn.close()

    if train is None:
        raise HTTPException(404, "Пойыз табылмады")

    return templates.TemplateResponse(
        request=request,
        name="admin_edit_train.html",
        context={
            "user": user,
            "train": dict(train), "schedule_locked": booking_count > 0
        }
    )


@app.post("/admin/trains/{train_id}/edit")
def admin_update_train(
    request: Request,
    train_id: int,
    train_number: str = Form(...),
    departure_city: str = Form(...),
    arrival_city: str = Form(...),
    train_date: str = Form(...),
    departure_time: str = Form(...),
    arrival_time: str = Form(...),
    carriage_type: str = Form(...),
    price: int = Form(...),
    available_seats: int = Form(...)
):
    require_admin(request)

    train_number = train_number.strip()
    departure_city = departure_city.strip()
    arrival_city = arrival_city.strip()

    if not train_number or not departure_city or not arrival_city:
        raise HTTPException(400, "Барлық мәліметті толтырыңыз")

    if departure_city.casefold() == arrival_city.casefold():
        raise HTTPException(400, "Қалалар бірдей болмауы керек")

    try:
        datetime.strptime(train_date, "%Y-%m-%d")
        datetime.strptime(departure_time, "%H:%M")
        datetime.strptime(arrival_time, "%H:%M")
    except ValueError:
        raise HTTPException(400, "Күн немесе уақыт дұрыс емес")

    if carriage_type not in (
        "Купе", "Плацкарт", "Отыратын орын"
    ):
        raise HTTPException(400, "Вагон түрі дұрыс емес")

    if price <= 0 or not 1 <= available_seats <= 200:
        raise HTTPException(400, "Баға немесе орын саны дұрыс емес")

    conn = get_connection()

    try:
        conn.execute("BEGIN IMMEDIATE")

        train = conn.execute(
            "SELECT * FROM trains WHERE id = ?",
            (train_id,)
        ).fetchone()

        if train is None:
            raise HTTPException(404, "Пойыз табылмады")

        booking_info = conn.execute(
            """
            SELECT COUNT(*) AS booking_count,
                   MAX(seat_number) AS max_seat
            FROM bookings
            WHERE train_id = ? AND status = 'confirmed'
            """,
            (train_id,)
        ).fetchone()

        if booking_info["booking_count"] > 0:
            requested = (departure_city, arrival_city, train_date, departure_time, arrival_time, carriage_type)
            existing = tuple(train[key] for key in (
                "departure_city", "arrival_city", "train_date", "departure_time", "arrival_time", "carriage_type"
            ))
            if requested != existing:
                raise HTTPException(409, "Белсенді брондаулары бар пойыздың бағыты мен кестесі бекітілген")
            if (
                booking_info["max_seat"] is not None
                and available_seats < booking_info["max_seat"]
            ):
                raise HTTPException(
                    400,
                    "Брондалған орындарды азайтуға болмайды"
                )

            conn.execute(
                """
                UPDATE trains
                SET train_number = ?,
                    price = ?,
                    available_seats = ?
                WHERE id = ?
                """,
                (
                    train_number,
                    price,
                    available_seats,
                    train_id
                )
            )
        else:
            conn.execute(
                """
                UPDATE trains
                SET train_number = ?,
                    departure_city = ?,
                    arrival_city = ?,
                    train_date = ?,
                    departure_time = ?,
                    arrival_time = ?,
                    carriage_type = ?,
                    price = ?,
                    available_seats = ?
                WHERE id = ?
                """,
                (
                    train_number,
                    departure_city,
                    arrival_city,
                    train_date,
                    departure_time,
                    arrival_time,
                    carriage_type,
                    price,
                    available_seats,
                    train_id
                )
            )

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()

    return RedirectResponse(
        "/admin/trains",
        status_code=303
    )


@app.post("/admin/trains/{train_id}/delete")
def admin_delete_train(
    request: Request,
    train_id: int
):
    require_admin(request)

    conn = get_connection()

    try:
        conn.execute("BEGIN IMMEDIATE")

        result = conn.execute(
            "UPDATE trains SET archived = 1 WHERE id = ?",
            (train_id,)
        )
        if result.rowcount == 0:
            raise HTTPException(404, "Пойыз табылмады")

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()

    return RedirectResponse(
        "/admin/trains",
        status_code=303
    )

# =====================================
# ADMIN — БРОНДАУЛАРДЫ БАСҚАРУ
# =====================================

@app.get("/admin/bookings", response_class=HTMLResponse)
def admin_bookings(request: Request):
    user = require_admin(request)
    conn = get_connection()

    try:
        bookings = conn.execute(
            """
            SELECT b.id, b.full_name, b.seat_number,
                   b.status, b.booking_date,
                   t.train_number, t.departure_city,
                   t.arrival_city, t.train_date,
                   t.departure_time, COALESCE(b.fare, t.price) AS price,
                   CASE WHEN b.checkout IS NULL THEN 'legacy'
                        WHEN EXISTS (SELECT 1 FROM payments p WHERE p.checkout = b.checkout AND p.status = 'succeeded') THEN 'succeeded'
                        WHEN EXISTS (SELECT 1 FROM payments p WHERE p.checkout = b.checkout AND p.status = 'failed') THEN 'failed'
                        ELSE 'pending' END AS payment_status
            FROM bookings b
            JOIN trains t ON t.id = b.train_id
            ORDER BY b.id DESC
            """
        ).fetchall()
    finally:
        conn.close()

    return templates.TemplateResponse(
        request=request,
        name="admin_bookings.html",
        context={
            "user": user,
            "bookings": [dict(b) for b in bookings]
        }
    )


@app.post("/admin/bookings/{booking_id}/cancel")
def admin_cancel_booking(
    request: Request,
    booking_id: int
):
    require_admin(request)
    conn = get_connection()

    try:
        conn.execute("BEGIN IMMEDIATE")

        booking = conn.execute(
            """
            SELECT b.status, t.train_date, t.departure_time
            FROM bookings b
            JOIN trains t ON t.id = b.train_id
            WHERE b.id = ?
            """,
            (booking_id,)
        ).fetchone()

        if booking is None:
            raise HTTPException(404, "Брондау табылмады")

        if booking["status"] != "confirmed":
            raise HTTPException(400, "Брондау белсенді емес")

        if departure_at(booking) <= local_now():
            raise HTTPException(
                400,
                "Пойыз жүріп кеткен билетті болдырмауға болмайды"
            )

        cancel_booking(conn, booking_id)
        conn.commit()

    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    return RedirectResponse("/admin/bookings", status_code=303)


@app.post("/admin/bookings/{booking_id}/confirm")
def admin_confirm_booking(
    request: Request,
    booking_id: int
):
    require_admin(request)
    conn = get_connection()

    try:
        conn.execute("BEGIN IMMEDIATE")

        booking = conn.execute(
            """
            SELECT b.train_id, b.seat_number, b.status, t.archived, b.checkout,
                   t.train_date, t.departure_time,
                   t.available_seats
            FROM bookings b
            JOIN trains t ON t.id = b.train_id
            WHERE b.id = ?
            """,
            (booking_id,)
        ).fetchone()

        if booking is None:
            raise HTTPException(404, "Брондау табылмады")

        if booking["status"] != "cancelled":
            raise HTTPException(400, "Тек қайтарылған билет расталады")

        if departure_at(booking) <= local_now():
            raise HTTPException(
                400,
                "Өтіп кеткен рейске билет растауға болмайды"
            )

        if booking["checkout"] and not conn.execute(
            "SELECT 1 FROM payments WHERE checkout = ? AND status = 'succeeded'", (booking["checkout"],)
        ).fetchone():
            raise HTTPException(400, "Тапсырыс жабылған")
        if booking["archived"] or booking["seat_number"] > booking["available_seats"]:
            raise HTTPException(400, "Бұл орын енді қолжетімсіз")

        conn.execute(
            """
            UPDATE bookings
            SET status = 'confirmed'
            WHERE id = ?
            """,
            (booking_id,)
        )

        conn.commit()

    except sqlite3.IntegrityError:
        conn.rollback()
        raise HTTPException(
            409,
            "Бұл орын басқа жолаушыға брондалған"
        )

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()

    return RedirectResponse("/admin/bookings", status_code=303)

# =====================================
# ADMIN — ПАЙДАЛАНУШЫЛАР
# =====================================

@app.get("/admin/users", response_class=HTMLResponse)
def admin_users(request: Request):
    user = require_admin(request)

    conn = get_connection()

    try:
        accounts = conn.execute(
            """
            SELECT
                u.id,
                u.full_name,
                u.email,
                u.phone,
                u.role,
                COUNT(b.id) AS ticket_count
            FROM users u
            LEFT JOIN bookings b
                ON b.user_id = u.id
            GROUP BY
                u.id,
                u.full_name,
                u.email,
                u.phone,
                u.role
            ORDER BY u.id DESC
            """
        ).fetchall()

    finally:
        conn.close()

    users = [dict(account) for account in accounts]

    total_users = len(users)

    total_admins = sum(
        1 for account in users
        if account["role"] == "admin"
    )

    total_passengers = total_users - total_admins

    return templates.TemplateResponse(
        request=request,
        name="admin_users.html",
        context={
            "user": user,
            "users": users,
            "total_users": total_users,
            "total_admins": total_admins,
            "total_passengers": total_passengers
        }
    )

# =====================================
# RAILWAY PRO — ЖОЛҒА ШЫҒУ ЕСКЕРТУЛЕРІ
# =====================================



def init_departure_reminders():
    conn = get_connection()
    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS departure_reminders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                booking_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                reminder_type TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(booking_id, reminder_type)
            )
        """)
        conn.commit()
    finally:
        conn.close()


init_departure_reminders()
migrate()


def save_departure_reminders(now=None):
    now = now or local_now()
    with closing(get_connection()) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        expire_unpaid(conn)
        bookings = conn.execute("""
            SELECT b.id, b.user_id, t.train_number, t.departure_city, t.arrival_city,
                   t.train_date, t.departure_time
            FROM bookings b
            JOIN trains t ON t.id = b.train_id
            WHERE b.status = 'confirmed' AND b.user_id IS NOT NULL AND t.train_date >= ?
              AND (b.checkout IS NULL OR EXISTS (
                  SELECT 1 FROM payments p WHERE p.checkout = b.checkout AND p.status = 'succeeded'
              ))
        """, (now.date().isoformat(),)).fetchall()
        saved = 0
        for booking in bookings:
            try:
                remaining = departure_at(booking) - now
            except (ValueError, TypeError):
                continue
            if timedelta(hours=1) < remaining <= timedelta(hours=24):
                kind = "24_hours"
            elif timedelta(0) < remaining <= timedelta(hours=1):
                kind = "1_hour"
            else:
                continue
            cursor = conn.execute("""
                INSERT INTO departure_reminders (booking_id, user_id, reminder_type, message, created_at)
                VALUES (?, ?, ?, ?, ?) ON CONFLICT(booking_id, reminder_type) DO NOTHING
            """, (booking["id"], booking["user_id"], kind, format_reminder(booking, kind, "kk"),
                  now.isoformat(timespec="seconds")))
            if not cursor.rowcount:
                continue
            saved += 1
            if push_config():
                conn.execute("""
                    INSERT INTO reminder_deliveries (reminder_id, channel, destination)
                    SELECT ?, 'push', p.id FROM push_subscriptions p
                    JOIN user_sessions s ON s.token_hash = p.session_hash
                    WHERE p.user_id = ? AND datetime(s.expires_at) > datetime('now')
                """, (cursor.lastrowid, booking["user_id"]))
            if email_config():
                conn.execute("INSERT INTO reminder_deliveries (reminder_id, channel, destination) VALUES (?, 'email', ?)",
                             (cursor.lastrowid, booking["user_id"]))
        return saved


def format_reminder(booking, kind, lang):
    hours = 1 if kind == "1_hour" else 24
    route = f"{translate(booking['departure_city'], lang)} → {translate(booking['arrival_city'], lang)}"
    if lang == "ru":
        window = "До отправления не более 1 часа" if hours == 1 else "До отправления не более 24 часов"
    else:
        window = f"Жөнелуге {hours} сағаттан аспайтын уақыт қалды"
    return f"№{booking['train_number']} · {route} · {booking['train_date']} {booking['departure_time']}. {window}."


@app.post("/admin/reminders/check")
def admin_check_reminders(request: Request):
    require_admin(request)

    saved = save_departure_reminders()

    return {
        "success": True,
        "saved_reminders": saved
    }


@app.get("/api/departure-reminders", include_in_schema=False)
@app.get("/api/my-reminders")
def my_saved_reminders(request: Request):
    user = get_current_user(request)

    if user is None:
        raise HTTPException(401, "Жүйеге кіріңіз")

    lang = get_language(request)
    with closing(get_connection()) as conn:
        reminders = conn.execute("""
            SELECT r.id, r.booking_id, r.reminder_type, r.message, r.created_at, r.read_at,
                   t.train_number, t.departure_city, t.arrival_city, t.train_date, t.departure_time,
                   b.status AS booking_status
            FROM departure_reminders r
            LEFT JOIN bookings b ON b.id = r.booking_id
            LEFT JOIN trains t ON t.id = b.train_id
            WHERE r.user_id = ? ORDER BY r.id DESC
        """, (user["id"],)).fetchall()
        result = []
        for row in reminders:
            item = {key: row[key] for key in ("id", "booking_id", "reminder_type", "created_at", "read_at", "message")}
            item["active"] = row["booking_status"] == "confirmed" and departure_at(row) > local_now()
            if lang == "ru":
                item["message"] = (format_reminder(row, row["reminder_type"], lang) if row["train_number"]
                                   else translate("Жөнелту ескертуі", lang))
            result.append(item)
        push_enabled = bool(push_config() and conn.execute(
            "SELECT 1 FROM push_subscriptions WHERE user_id = ? AND session_hash = ?",
            (user["id"], hash_session_token(request.cookies["railway_session"]))
        ).fetchone())
    return JSONResponse({"count": len(result), "unread": sum(not row["read_at"] for row in result),
                         "reminders": result, "push_enabled": push_enabled},
                        headers={"Cache-Control": "private, no-store"})


@app.post("/api/my-reminders/{reminder_id}/read")
def read_reminder(request: Request, reminder_id: int):
    user = get_current_user(request)
    if user is None:
        raise HTTPException(401, "Жүйеге кіріңіз")
    with closing(get_connection()) as conn, conn:
        updated = conn.execute("""
            UPDATE departure_reminders SET read_at = COALESCE(read_at, ?)
            WHERE user_id = ? AND id = ?
        """, (local_now().isoformat(), user["id"], reminder_id))
        if not updated.rowcount:
            raise HTTPException(404, "Ескерту табылмады")
    return {"ok": True}


@app.get("/sw.js", include_in_schema=False)
def service_worker():
    return FileResponse(BASE_DIR / "static/js/sw.js", media_type="text/javascript",
                        headers={"Cache-Control": "no-cache"})


@app.get("/api/push/config")
def browser_push_config(request: Request):
    if not get_current_user(request):
        raise HTTPException(401, "Жүйеге кіріңіз")
    config = push_config()
    return {"public_key": config[0] if config else None}


@app.post("/api/push/subscription")
async def add_push_subscription(request: Request):
    user = get_current_user(request)
    if user is None:
        raise HTTPException(401, "Жүйеге кіріңіз")
    if not push_config():
        raise HTTPException(503, "Push параметрлері орнатылмаған")
    try:
        subscription = await request.json()
        endpoint, p256dh, auth = valid_subscription(subscription)
    except (ValueError, TypeError, KeyError):
        raise HTTPException(400, "Жазылым деректері дұрыс емес")
    with closing(get_connection()) as conn, conn:
        conn.execute("""
            INSERT INTO push_subscriptions (user_id, endpoint, p256dh, auth, language, session_hash)
            VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(endpoint) DO UPDATE SET
            user_id = excluded.user_id, p256dh = excluded.p256dh, auth = excluded.auth, language = excluded.language,
            session_hash = excluded.session_hash
        """, (user["id"], endpoint, p256dh, auth, get_language(request),
              hash_session_token(request.cookies["railway_session"])))
    return {"ok": True}


async def reminder_worker():
    while True:
        try:
            await asyncio.to_thread(save_departure_reminders)
            await asyncio.to_thread(deliver_reminders, format_reminder, local_now, departure_at)
        except Exception:
            logging.getLogger(__name__).exception("Reminder worker failed")
        await asyncio.sleep(60)
