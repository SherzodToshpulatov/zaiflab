"""ZaifLab platformasining umumiy qismi: baza, autentifikatsiya, flaglar.

DIQQAT: platformaning o'zi (login, progress) XAVFSIZ yozilgan.
Ataylab zaif kod faqat modules/ papkasidagi laboratoriyalarda.
"""
import hashlib
import hmac
import math
import os
import re
import secrets
import sqlite3
import time
from functools import wraps

from flask import current_app, flash, g, redirect, request, session, url_for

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

# Login xatolari (soniya)
MAX_KECHIKISH = 60
XATO_OYNASI = 15 * 60  # shuncha vaqt xato bo'lmasa, hisob noldan boshlanadi
QURILMA_MUDDATI = 30 * 24 * 3600
BLOK_CHEGARASI = 3  # shuncha xatodan keyin o'qituvchi panelida kutish tugagach ham ko'rinadi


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
    # Kechiktirish hisobi vaqtinchalik: eski tuzilishdagi jadval (ip ustunli) qayta yaratiladi
    if "ip" in {r[1] for r in con.execute("PRAGMA table_info(login_xatolari)")}:
        con.execute("DROP TABLE login_xatolari")
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS login_xatolari (
            login TEXT NOT NULL,
            manba TEXT NOT NULL,
            soni INTEGER NOT NULL,
            oxirgi REAL NOT NULL,
            PRIMARY KEY (login, manba)
        )
        """
    )
    con.execute("DROP TABLE IF EXISTS urinishlar")  # eski cheklovning vaqtinchalik jadvali
    # Eski bazalar uchun migratsiya
    ustunlar = {r[1] for r in con.execute("PRAGMA table_info(users)")}
    if "sessiya" not in ustunlar:
        con.execute("ALTER TABLE users ADD COLUMN sessiya TEXT NOT NULL DEFAULT ''")
    if "parol_almashtirish" not in ustunlar:
        con.execute("ALTER TABLE users ADD COLUMN parol_almashtirish INTEGER NOT NULL DEFAULT 0")
    if "qurilma_avlodi" not in ustunlar:
        con.execute("ALTER TABLE users ADD COLUMN qurilma_avlodi TEXT NOT NULL DEFAULT ''")
    for ustun in ("sessiya", "qurilma_avlodi"):
        for (user_id,) in con.execute(f"SELECT id FROM users WHERE {ustun} = ''").fetchall():
            con.execute(f"UPDATE users SET {ustun} = ? WHERE id = ?", (yangi_sessiya(), user_id))
    con.execute("COMMIT")
    con.close()


# --------------------------------------- Login urinishlari: progressiv kechiktirish

def hozir():
    return time.time()


def login_kaliti(username):
    return username.lower()[:32]


def kechikish(soni):
    """soni-xatodan keyingi kutish: 1, 2, 4, 8 ... soniya, ko'pi bilan MAX_KECHIKISH."""
    return min(2 ** min(soni - 1, 30), MAX_KECHIKISH)


def qolgan_kutish(soni, oxirgi, vaqt):
    return max(0, min(math.ceil(oxirgi + kechikish(soni) - vaqt), kechikish(soni)))


def urinish_boshla(username, manba):
    """(ruxsat, soniya): rad etilsa — qolgan kutish, ruxsat bo'lsa — xato chiqqandagi kutish.

    Hisob (login + manba) bo'yicha; manba — tanish qurilma yoki IP. Server uxlamaydi (worker band bo'lmasin), erta kelgan
    so'rovni rad etadi. Rad etilgan so'rov sanalmaydi va kutishni uzaytirmaydi. Urinish parol
    tekshirilishidan oldin yoziladi: parallel so'rovlar bilan chetlab o'tib bo'lmaydi.
    """
    db, login = get_db(), login_kaliti(username)
    db.execute("BEGIN IMMEDIATE")
    vaqt = hozir()  # qulf olingandan keyin
    db.execute("DELETE FROM login_xatolari WHERE oxirgi NOT BETWEEN ? AND ?",
               (vaqt - XATO_OYNASI, vaqt + MAX_KECHIKISH))
    row = db.execute("SELECT soni, oxirgi FROM login_xatolari WHERE login = ? AND manba = ?", (login, manba)).fetchone()
    qolgan = qolgan_kutish(row["soni"], row["oxirgi"], vaqt) if row else 0
    soni = row["soni"] + 1 if row else 1
    if not qolgan:
        db.execute("INSERT OR REPLACE INTO login_xatolari (login, manba, soni, oxirgi) VALUES (?, ?, ?, ?)",
                   (login, manba, soni, vaqt))
    db.commit()
    return (False, qolgan) if qolgan else (True, kechikish(soni))


def urinish_tozala(username, manba=None):
    """manba=None — barcha manbalar bo'yicha (o'qituvchi hisobni ochganda)."""
    db = get_db()
    db.execute("DELETE FROM login_xatolari WHERE login = ? AND (? IS NULL OR manba = ?)",
               (login_kaliti(username), manba, manba))
    db.commit()


def manba_nomi(manba):
    tur, _, qiymat = manba.partition(":")
    return qiymat if tur == "ip" else "tanish qurilma"


def bloklangan_hisoblar():
    """Hozir kutayotgan yoki yaqinda BLOK_CHEGARASI marta adashgan hisoblar.

    Faqat mavjud hisoblar: login maydoniga adashib parol yozilgan bo'lishi mumkin, u ko'rinmasin.
    """
    vaqt, db = hozir(), get_db()
    xatolar = {}
    for x in db.execute("SELECT * FROM login_xatolari WHERE oxirgi BETWEEN ? AND ? ORDER BY manba",
                        (vaqt - XATO_OYNASI, vaqt + MAX_KECHIKISH)):
        qolgan = qolgan_kutish(x["soni"], x["oxirgi"], vaqt)
        if qolgan or x["soni"] >= BLOK_CHEGARASI:
            xatolar.setdefault(x["login"], []).append({"nomi": manba_nomi(x["manba"]), "soni": x["soni"], "qolgan": qolgan})
    users = db.execute("SELECT id, username FROM users ORDER BY username").fetchall()
    return [{"id": u["id"], "username": u["username"], "manbalar": xatolar[login_kaliti(u["username"])]}
            for u in users if login_kaliti(u["username"]) in xatolar]


# ------------------------------------------------ Tanish qurilma (OWASP device cookie)
# Cookie: nonce.vaqt.imzo. Imzo login va foydalanuvchining joriy "avlodi"ga bog'langan: avlod
# almashsa, shu loginning barcha cookie'lari bekor bo'ladi. Cookie parol o'rnini bosmaydi, faqat
# urinishlar qaysi hisobda sanalishini belgilaydi.

def _qurilma_imzosi(user, nonce, vaqt):
    asosiy = current_app.config["SECRET_KEY"].encode()
    kalit = hmac.new(asosiy, b"zaiflab:tanish-qurilma:v1", hashlib.sha256).digest()
    xabar = "\n".join((login_kaliti(user["username"]), user["qurilma_avlodi"], nonce, vaqt))
    return hmac.new(kalit, xabar.encode(), hashlib.sha256).hexdigest()


def qurilma_yarat(user):
    nonce, vaqt = secrets.token_hex(16), str(int(hozir()))
    return f"{nonce}.{vaqt}.{_qurilma_imzosi(user, nonce, vaqt)}"


def qurilma_tekshir(user, cookie):
    """Cookie shu foydalanuvchiniki va yaroqli bo'lsa — nonce, aks holda None."""
    m = re.fullmatch(r"([0-9a-f]{32})\.([0-9]{1,12})\.([0-9a-f]{64})", cookie or "")
    if user is None or m is None:
        return None
    nonce, vaqt, imzo = m.groups()
    if not hmac.compare_digest(imzo, _qurilma_imzosi(user, nonce, vaqt)):
        return None
    # Muddat brauzerga ishonmay, serverda ham tekshiriladi
    return nonce if -MAX_KECHIKISH <= hozir() - int(vaqt) < QURILMA_MUDDATI else None


def qurilmalarni_bekor_qil(user_id):
    db = get_db()
    db.execute("UPDATE users SET qurilma_avlodi = ? WHERE id = ?", (yangi_sessiya(), user_id))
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
