"""ZaifLab platformasining umumiy qismi: baza, autentifikatsiya, flaglar.

DIQQAT: platformaning o'zi (login, progress) XAVFSIZ yozilgan.
Ataylab zaif kod faqat modules/ papkasidagi laboratoriyalarda.
"""
import hashlib
import hmac
import os
import sqlite3
import time
from functools import wraps

from flask import g, redirect, session, url_for, flash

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


def init_db():
    os.makedirs(DATA_DIR, exist_ok=True)
    con = sqlite3.connect(DB_PATH)
    con.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            is_teacher INTEGER NOT NULL DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS solves (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id),
            module TEXT NOT NULL,
            level TEXT NOT NULL,
            solved_at TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user_id, module, level)
        );
        """
    )
    con.commit()
    con.close()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Avval tizimga kiring.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def teacher_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("is_teacher"):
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
