"""ZaifLab platformasining umumiy qismi: baza, autentifikatsiya, flaglar.

DIQQAT: platformaning o'zi (login, progress) XAVFSIZ yozilgan.
Ataylab zaif kod faqat modules/ papkasidagi laboratoriyalarda.
"""
import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from functools import wraps

from flask import flash, g, redirect, request, session, url_for

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("ZAIFLAB_DATA", os.path.join(BASE_DIR, "data"))
DB_PATH = os.path.join(DATA_DIR, "platform.db")

LEVELS = {
    "oson": "Oson",
    "orta": "O'rta",
    "qiyin": "Qiyin",
    "xavfsiz": "Xavfsiz",
}
SOLVABLE_LEVELS = ["oson", "orta", "qiyin"]

MAX_URINISH = 10
URINISH_OYNASI = 5 * 60  # soniya


def load_secret_key():
    """Maxfiy kalitni faylda saqlaymiz — qayta ishga tushganda flaglar o'zgarmasin.

    Fayl O_EXCL bilan atomik yaratiladi: bir vaqtda ishga tushgan processlardan faqat
    bittasi kalit yozadi, qolganlari o'shani o'qiydi.
    """
    if os.environ.get("ZAIFLAB_SECRET"):
        return os.environ["ZAIFLAB_SECRET"]
    os.makedirs(DATA_DIR, exist_ok=True)
    path = os.path.join(DATA_DIR, "secret.key")
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        os.chmod(path, 0o600)
        # Boshqa process yaratgan, lekin hali yozib ulgurmagan bo'lishi mumkin
        for _ in range(100):
            with open(path) as f:
                key = f.read().strip()
            if key:
                return key
            time.sleep(0.05)
        raise RuntimeError(f"secret.key bo'sh qolgan: {path}. Faylni o'chirib, qayta ishga tushiring.")
    key = os.urandom(32).hex()
    with os.fdopen(fd, "w") as f:
        f.write(key)
    return key


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def yangi_sessiya():
    return secrets.token_hex(16)


def init_db():
    os.makedirs(DATA_DIR, exist_ok=True)
    os.close(os.open(DB_PATH, os.O_CREAT | os.O_RDWR, 0o600))
    os.chmod(DB_PATH, 0o600)  # parol xeshlari: faqat egasi o'qisin
    con = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)
    con.execute("BEGIN IMMEDIATE")  # bir nechta worker bir vaqtda migratsiya qilmasin
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            is_teacher INTEGER NOT NULL DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS solves (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id),
            module TEXT NOT NULL,
            level TEXT NOT NULL,
            solved_at TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user_id, module, level)
        )
        """
    )
    con.execute("CREATE TABLE IF NOT EXISTS urinishlar (kalit TEXT NOT NULL, vaqt REAL NOT NULL)")
    # Eski bazalar uchun migratsiya
    ustunlar = {r[1] for r in con.execute("PRAGMA table_info(users)")}
    if "sessiya" not in ustunlar:
        con.execute("ALTER TABLE users ADD COLUMN sessiya TEXT NOT NULL DEFAULT ''")
    if "parol_almashtirish" not in ustunlar:
        con.execute("ALTER TABLE users ADD COLUMN parol_almashtirish INTEGER NOT NULL DEFAULT 0")
    for (user_id,) in con.execute("SELECT id FROM users WHERE sessiya = ''").fetchall():
        con.execute("UPDATE users SET sessiya = ? WHERE id = ?", (yangi_sessiya(), user_id))
    con.execute("COMMIT")
    con.close()


# ------------------------------------------------- Login urinishlari cheklovi

def urinish_mumkin(kalit):
    """Urinishni sanaydi (5 daqiqada 10 ta). Tekshirish va yozish bitta tranzaksiyada."""
    db, hozir = get_db(), time.time()
    db.execute("BEGIN IMMEDIATE")
    db.execute("DELETE FROM urinishlar WHERE vaqt <= ?", (hozir - URINISH_OYNASI,))
    soni = db.execute("SELECT COUNT(*) FROM urinishlar WHERE kalit = ?", (kalit,)).fetchone()[0]
    if soni < MAX_URINISH:
        db.execute("INSERT INTO urinishlar VALUES (?, ?)", (kalit, hozir))
    db.commit()
    return soni < MAX_URINISH


def urinish_tozala(kalit, prefiks=False):
    db = get_db()
    if prefiks:
        db.execute("DELETE FROM urinishlar WHERE substr(kalit, 1, ?) = ?", (len(kalit), kalit))
    else:
        db.execute("DELETE FROM urinishlar WHERE kalit = ?", (kalit,))
    db.commit()


# ------------------------------------------------------------ Sessiya va huquqlar

def load_user():
    """Sessiya egasi bazadan. Cookie'ga emas, bazadagi sessiya belgisi va huquqqa ishonamiz."""
    user_id, belgi = session.get("user_id"), session.get("sessiya")
    if user_id is None or not belgi:
        return None
    user = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None or not hmac.compare_digest(user["sessiya"].encode(), belgi.encode()):
        return None
    return user


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        g.user = load_user()
        if g.user is None:
            session.clear()
            flash("Avval tizimga kiring.", "warning")
            return redirect(url_for("login"))
        # O'qituvchi tiklagan vaqtinchalik parol bilan faqat parolni almashtirish mumkin
        if g.user["parol_almashtirish"] and request.endpoint != "change_password":
            flash("Vaqtinchalik parol bilan kirdingiz. Yangi parol o'rnating.", "warning")
            return redirect(url_for("change_password"))
        return view(*args, **kwargs)
    return wrapped


def teacher_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None or not g.user["is_teacher"]:
            flash("Bu sahifa faqat o'qituvchi uchun.", "danger")
            return redirect(url_for("index"))
        return view(*args, **kwargs)
    return wrapped


def current_level():
    return session.get("level", "oson")


def make_flag(user_id, module, level):
    """Har bir talaba uchun alohida flag — flaglarni bir-biriga uzatib bo'lmaydi."""
    from flask import current_app
    key = current_app.config["SECRET_KEY"].encode()
    msg = f"{user_id}:{module}:{level}".encode()
    digest = hmac.new(key, msg, hashlib.sha256).hexdigest()[:16]
    return f"ZAIF{{{digest}}}"


def solved_levels(user_id, module):
    rows = get_db().execute(
        "SELECT level FROM solves WHERE user_id = ? AND module = ?",
        (user_id, module),
    ).fetchall()
    return {r["level"] for r in rows}
