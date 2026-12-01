"""Kuchsiz autentifikatsiya laboratoriyasi — TezPay kirish sahifasi.

Izolyatsiya:
- soxta foydalanuvchilar har so'rovda xotirada (:memory:) yaratiladi, platforma
  login'i, sessiyasi va platform.db ga aloqasi yo'q;
- so'rovlar orasida kerak holat (urinishlar, tiklash tokenlari, yangi parollar) alohida
  data/lab_auth.db faylida, talaba va daraja bo'yicha ajratilgan, muddati tugagach o'chadi.
  Cookie'da saqlab bo'lmaydi: eski cookie'ni qayta yuborib rate limitni aylanib o'tish mumkin.
"""
import hashlib
import hmac
import inspect
import os
import secrets
import sqlite3
import time
from contextlib import closing
from functools import lru_cache

from flask import Blueprint, current_app, render_template, request, session
from werkzeug.security import check_password_hash, generate_password_hash

import core

bp = Blueprint("auth", __name__, url_prefix="/modul/auth")
MODULE = "auth"

MIJOZ, MIJOZ_PAROL = "mijoz", "mijoz-2024"  # talabaning o'z hisobi
MAX_URINISH = 5
OYNA = 5 * 60           # soniya
TOKEN_MUDDATI = 10 * 60
PAROL_MUDDATI = 60 * 60
MIN_PAROL = 8
MAX_MAYDON = 128
TEZ_HASH = "pbkdf2:sha256:1000"  # yechiladigan darajalar uchun: brute-force serverni band qilmasin

BIR_XIL_XATO = "Login yoki parol noto'g'ri."
TIKLASH_XABARI = "Agar bunday hisob bo'lsa, emailiga tiklash tokeni yuborildi."
TOKEN_XATO = "Token noto'g'ri yoki muddati o'tgan."


def _lugat(nom):
    with open(os.path.join(core.BASE_DIR, "static", "auth", nom), encoding="utf-8") as f:
        return f.read().split()


PAROLLAR = _lugat("parollar.txt")
LOGINLAR = _lugat("loginlar.txt")


# ------------------------------------------------------- Soxta foydalanuvchilar

def _sir(user_id, nom):
    key = current_app.config["SECRET_KEY"].encode()
    return hmac.new(key, f"auth-lab:{user_id}:{nom}".encode(), hashlib.sha256).hexdigest()


def tanla(user_id, nom, royxat):
    """Har bir talabaga ro'yxatdan alohida element — javobni ko'chirib bo'lmaydi."""
    return royxat[int(_sir(user_id, nom), 16) % len(royxat)]


def admin_login(user_id, level):
    return tanla(user_id, "login", LOGINLAR) if level == "orta" else "admin"


@lru_cache(maxsize=None)
def _kuchli_hash(parol):
    return generate_password_hash(parol)


# Hech kim bilmaydigan parollar: xavfsiz darajadagi admin va mavjud bo'lmagan login uchun
_NOMALUM = secrets.token_urlsafe(32)
_SOXTA = secrets.token_urlsafe(32)


def soxta_hash():
    return _kuchli_hash(_SOXTA)


def lab_db(user_id, level):
    if level == "xavfsiz":
        soxta_hash()  # keshni oldindan to'ldiramiz: birinchi so'rov vaqti ham farq qilmasin
        hashlar = {MIJOZ: _kuchli_hash(MIJOZ_PAROL), "admin": _kuchli_hash(_NOMALUM)}
    else:
        parol = _sir(user_id, "kuchli") if level == "qiyin" else tanla(user_id, f"parol:{level}", PAROLLAR)
        hashlar = {MIJOZ: generate_password_hash(MIJOZ_PAROL, TEZ_HASH),
                   admin_login(user_id, level): generate_password_hash(parol, TEZ_HASH)}
    with closing(holat_db()) as db:
        hashlar.update(db.execute(
            "SELECT login, hash FROM parollar WHERE user_id = ? AND level = ? AND vaqt > ?",
            (user_id, level, time.time() - PAROL_MUDDATI),
        ).fetchall())
    con = sqlite3.connect(":memory:")
    con.row_factory = sqlite3.Row
    con.execute("CREATE TABLE foydalanuvchilar (login TEXT PRIMARY KEY, parol_hash TEXT, admin INTEGER)")
    con.executemany(
        "INSERT INTO foydalanuvchilar VALUES (?, ?, ?)",
        [(login, h, login != MIJOZ) for login, h in hashlar.items()],
    )
    return con


def top(con, login):
    return con.execute("SELECT * FROM foydalanuvchilar WHERE login = ?", (login,)).fetchone()


# ------------------------------------------------- So'rovlar orasidagi holat

def holat_db():
    db = sqlite3.connect(os.path.join(core.DATA_DIR, "lab_auth.db"), timeout=10, isolation_level=None)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS urinishlar (user_id INTEGER, amal TEXT, vaqt REAL);
        CREATE TABLE IF NOT EXISTS tokenlar (user_id INTEGER, level TEXT, login TEXT, hash TEXT, vaqt REAL,
                                             PRIMARY KEY (user_id, level, login));
        CREATE TABLE IF NOT EXISTS parollar (user_id INTEGER, level TEXT, login TEXT, hash TEXT, vaqt REAL,
                                             PRIMARY KEY (user_id, level, login));
        """
    )
    return db


def urinish_mumkin(user_id, amal):
    """Urinishni sanaydi. Tekshirish va yozish bitta tranzaksiyada: parallel so'rovlar o'tib ketmaydi."""
    hozir = time.time()
    with closing(holat_db()) as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("DELETE FROM urinishlar WHERE vaqt <= ?", (hozir - OYNA,))
        soni = db.execute(
            "SELECT COUNT(*) FROM urinishlar WHERE user_id = ? AND amal = ?", (user_id, amal)
        ).fetchone()[0]
        if soni < MAX_URINISH:
            db.execute("INSERT INTO urinishlar VALUES (?, ?, ?)", (user_id, amal, hozir))
        db.execute("COMMIT")
    return soni < MAX_URINISH


def _token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def token_saqla(user_id, level, login, token):
    with closing(holat_db()) as db:
        db.execute("INSERT OR REPLACE INTO tokenlar VALUES (?, ?, ?, ?, ?)",
                   (user_id, level, login, _token_hash(token), time.time()))


def token_ishlat(user_id, level, token):
    """Bir martalik: token topilsa darhol o'chiriladi va egasining login'i qaytadi."""
    with closing(holat_db()) as db:
        db.execute("DELETE FROM tokenlar WHERE vaqt <= ?", (time.time() - TOKEN_MUDDATI,))
        rows = db.execute("DELETE FROM tokenlar WHERE user_id = ? AND level = ? AND hash = ? RETURNING login",
                          (user_id, level, _token_hash(token))).fetchall()
    return rows[0][0] if rows else None


def parol_yangila(user_id, level, login, yangi):
    usul = "scrypt" if level == "xavfsiz" else TEZ_HASH
    with closing(holat_db()) as db:
        db.execute("DELETE FROM parollar WHERE vaqt <= ?", (time.time() - PAROL_MUDDATI,))
        db.execute("INSERT OR REPLACE INTO parollar VALUES (?, ?, ?, ?, ?)",
                   (user_id, level, login, generate_password_hash(yangi, usul), time.time()))


def xat_matni(login, token):
    """Faqat talabaning o'z pochtasi ko'rinadi — boshqalarning xati emas."""
    return f"Sizning tiklash tokeningiz: {token}" if login == MIJOZ else None


# ---------------------------------------------------------------- Darajalar
# Har bir funksiya talabaga "Manba kodni ko'rish" tugmasi orqali ko'rsatiladi.

def daraja_oson(con, form, user_id):
    # Urinishlar soni cheklanmagan, parol esa mashhur parollar lug'atidan
    user = top(con, form["login"])
    if user and check_password_hash(user["parol_hash"], form["parol"]):
        return {"user": user}
    return {"error": "Login yoki parol noto'g'ri."}


def daraja_orta(con, form, user_id):
    # "Himoya": administrator login'i endi "admin" emas — uni hech kim bilmaydi (?)
    user = top(con, form["login"])
    if user is None:
        return {"error": "Foydalanuvchi topilmadi."}
    if not check_password_hash(user["parol_hash"], form["parol"]):
        return {"error": "Parol noto'g'ri."}
    return {"user": user}


def daraja_qiyin(con, form, user_id):
    if form["amal"] == "tiklash":
        user = top(con, form["login"])
        xat = None
        if user:
            # "Himoya": token MD5 bilan "shifrlangan" va tasodifiyga o'xshaydi
            token = hashlib.md5(f"{user['login']}:{int(time.time())}".encode()).hexdigest()
            token_saqla(user_id, "qiyin", user["login"], token)
            xat = xat_matni(user["login"], token)
        return {"xabar": TIKLASH_XABARI, "xat": xat}

    if form["amal"] == "yangi_parol":
        if len(form["yangi"]) < MIN_PAROL:
            return {"error": f"Yangi parol kamida {MIN_PAROL} ta belgi bo'lsin."}
        login = token_ishlat(user_id, "qiyin", form["token"])
        if login is None:
            return {"error": TOKEN_XATO}
        parol_yangila(user_id, "qiyin", login, form["yangi"])
        return {"xabar": f"'{login}' paroli yangilandi. Endi kiring."}

    user = top(con, form["login"])
    if user and check_password_hash(user["parol_hash"], form["parol"]):
        return {"user": user}
    return {"error": BIR_XIL_XATO}


def daraja_xavfsiz(con, form, user_id):
    # 1) Rate limit: har bir amal uchun 5 daqiqada 5 ta urinish, hisob serverda
    if not urinish_mumkin(user_id, form["amal"]):
        return {"error": "Juda ko'p urinish. 5 daqiqadan keyin qayta urining.", "status": 429}

    if form["amal"] == "tiklash":
        # 2) Token kriptografik tasodifiy; javob hisob bor-yo'qligiga bog'liq emas
        token = secrets.token_urlsafe(32)
        user = top(con, form["login"])
        if user:
            token_saqla(user_id, "xavfsiz", user["login"], token)
        return {"xabar": TIKLASH_XABARI, "xat": xat_matni(form["login"], token)}

    if form["amal"] == "yangi_parol":
        if len(form["yangi"]) < MIN_PAROL:
            return {"error": f"Yangi parol kamida {MIN_PAROL} ta belgi bo'lsin."}
        login = token_ishlat(user_id, "xavfsiz", form["token"])  # bir martalik, 10 daqiqa
        if login is None:
            return {"error": TOKEN_XATO}
        parol_yangila(user_id, "xavfsiz", login, form["yangi"])
        return {"xabar": "Parol yangilandi. Endi kiring."}

    # 3) Bir xil xato va bir xil vaqt: login topilmasa ham hash hisoblanadi
    user = top(con, form["login"])
    togri = check_password_hash(user["parol_hash"] if user else soxta_hash(), form["parol"])
    if user and togri:
        return {"user": user}
    return {"error": BIR_XIL_XATO}


HANDLERS = {
    "oson": daraja_oson,
    "orta": daraja_orta,
    "qiyin": daraja_qiyin,
    "xavfsiz": daraja_xavfsiz,
}
TIKLASH_BOR = ("qiyin", "xavfsiz")

HINTS = {
    "oson": [
        "Administrator login'i — admin. Xato parolni ketma-ket 20 marta yuboring: server to'xtatadimi?",
        "Parol mashhur parollardan biri. Sahifadagi parollar lug'atini yuklab oling.",
        "Burp Intruder yoki Python (urllib) bilan lug'atni aylantiring. Platforma sessiyasi cookie'sini unutmang.",
        "POST /modul/auth/ — maydonlar: amal=kirish, login, parol. Javob uzunligi yoki matni boshqacha bo'lganini qidiring.",
    ],
    "orta": [
        "Avval mijoz login'iga noto'g'ri parol kiriting, keyin mavjud bo'lmagan login bilan sinang. Xatolar bir xilmi?",
        "\"Foydalanuvchi topilmadi\" va \"Parol noto'g'ri\" — farq qaysi login mavjudligini aytib beradi.",
        "Loginlar ro'yxatini istalgan parol bilan aylantiring. Matn manba kodda ham bor, shuning uchun faqat alert-danger blokidagi xatoni solishtiring.",
        "Topilgan login uchun parollar lug'atini ishlating.",
    ],
    "qiyin": [
        "Parol kuchli, lug'at yordam bermaydi. Parolni tiklash qanday ishlashiga qarang: mijoz uchun token so'rang.",
        "Manba kodda token nimadan yasalgan? Unda siz bilmaydigan biror narsa bormi?",
        "Token = md5(\"login:unix_vaqt\"). Server vaqtini javobning Date headeridan bilib olasiz.",
        "admin uchun tiklashni so'rang, vaqt atrofidagi bir necha soniya uchun tokenlarni hisoblab, yangi parol o'rnating va kiring.",
    ],
    "xavfsiz": [
        "Bu darajada hujum ishlamaydi. Oldingi darajalardagi skriptlaringizni shu yerda ishga tushiring.",
        "6-urinishda nima bo'ladi? Eski cookie'ni qayta yuborsangiz-chi? Hisob serverda saqlanadi.",
        "Mavjud va mavjud bo'lmagan login uchun xabar ham, javob vaqti ham bir xil. Soxta hash nima uchun kerak?",
        "secrets.token_urlsafe(32) — 256 bit tasodif. Vaqtni bilish tokenni topishga yordam bermaydi.",
    ],
}


@bp.route("/", methods=["GET", "POST"])
@core.login_required
def index():
    level = core.current_level()
    handler = HANDLERS[level]
    user_id = session["user_id"]

    natija = {}
    if request.method == "POST":
        form = {k: request.form.get(k, "")[:MAX_MAYDON] for k in ("login", "parol", "token", "yangi")}
        amal = request.form.get("amal")
        form["amal"] = amal if level in TIKLASH_BOR and amal in ("tiklash", "yangi_parol") else "kirish"
        con = lab_db(user_id, level)
        try:
            natija = handler(con, form, user_id)
        finally:
            con.close()

    user, flag = natija.get("user"), None
    if user and user["admin"] and level in core.SOLVABLE_LEVELS:
        flag = core.make_flag(user_id, MODULE, level)

    return render_template(
        "auth.html",
        module=MODULE,
        natija=natija,
        flag=flag,
        mijoz=(MIJOZ, MIJOZ_PAROL),
        tiklash=level in TIKLASH_BOR,
        hints=HINTS[level],
        source=inspect.getsource(handler),
        solved=core.solved_levels(user_id, MODULE),
    ), natija.get("status", 200)
