"""IDOR laboratoriyasi — BozorUz "Mening buyurtmalarim".

Har bir so'rov uchun xotirada (:memory:) yangi baza yaratiladi. Talaba doim bitta soxta
mijoz (SIZ) nomidan ishlaydi; flag boshqa mijozning buyurtmasidagi izohda.
"""
import base64
import hashlib
import hmac
import inspect
import sqlite3
import uuid

from flask import Blueprint, current_app, jsonify, render_template, session

import core

bp = Blueprint("idor", __name__, url_prefix="/modul/idor")
MODULE = "idor"

SIZ = 7  # laboratoriyadagi "kirgan" mijoz
MIJOZLAR = [(3, "Dilnoza"), (5, "Jasur"), (SIZ, "Siz"), (9, "Kamola")]
FLAG_ID = 1042
BUYURTMALAR = [
    (1040, 3, "Simsiz quloqchin", 350_000, "Eshik oldiga qoldiring"),
    (1041, SIZ, "Redmi Note 13", 2_900_000, "Ish vaqtida yetkazing"),
    (FLAG_ID, 5, "MacBook Air M3", 16_900_000, None),  # izohi — flag
    (1043, 9, "Powerbank 20000 mAh", 280_000, "Qo'ng'iroq qiling"),
    (1044, SIZ, "Telefon g'ilofi", 60_000, ""),
]


def buyurtma_uuid(user_id, buyurtma_id):
    """Taxmin qilib bo'lmaydigan, lekin so'rovlar orasida o'zgarmaydigan UUID."""
    key = current_app.config["SECRET_KEY"].encode()
    msg = f"idor-uuid:{user_id}:{buyurtma_id}".encode()
    return str(uuid.UUID(bytes=hmac.new(key, msg, hashlib.sha256).digest()[:16], version=4))


def lab_db(flag, user_id):
    con = sqlite3.connect(":memory:")
    con.row_factory = sqlite3.Row
    con.executescript(
        """
        CREATE TABLE mijozlar (id INTEGER PRIMARY KEY, ism TEXT);
        CREATE TABLE buyurtmalar (id INTEGER PRIMARY KEY, uuid TEXT, mijoz_id INTEGER,
                                  mahsulot TEXT, narx INTEGER, izoh TEXT);
        """
    )
    con.executemany("INSERT INTO mijozlar VALUES (?, ?)", MIJOZLAR)
    con.executemany(
        "INSERT INTO buyurtmalar VALUES (?, ?, ?, ?, ?, ?)",
        [(i, buyurtma_uuid(user_id, i), m, nom, narx, flag if i == FLAG_ID else izoh)
         for i, m, nom, narx, izoh in BUYURTMALAR],
    )
    return con


# ---------------------------------------------------------------- Darajalar
# Har bir funksiya talabaga "Manba kodni ko'rish" tugmasi orqali ko'rsatiladi.

def daraja_oson(con, mijoz_id, kod):
    return con.execute("SELECT * FROM buyurtmalar WHERE id = ?", (int(kod),)).fetchone()


def daraja_orta(con, mijoz_id, kod):
    # "Himoya": raqam ko'rinmasin deb base64 qilamiz
    buyurtma_id = int(base64.urlsafe_b64decode(kod).decode())
    return con.execute("SELECT * FROM buyurtmalar WHERE id = ?", (buyurtma_id,)).fetchone()


def daraja_qiyin(con, mijoz_id, kod):
    # "Himoya": UUID ni taxmin qilib bo'lmaydi, demak egasini tekshirish shart emas (?)
    return con.execute("SELECT * FROM buyurtmalar WHERE uuid = ?", (kod,)).fetchone()


def daraja_qiyin_api(con):
    # GET /api/buyurtmalar/oxirgi — bosh sahifadagi "Hozirgina sotib olindi" vidjeti uchun
    return con.execute("SELECT uuid, mahsulot FROM buyurtmalar ORDER BY id DESC").fetchall()


def daraja_xavfsiz(con, mijoz_id, kod):
    # To'g'ri yechim: har bir so'rovda buyurtma aynan shu mijozniki ekani tekshiriladi.
    # mijoz_id foydalanuvchidan emas, server sessiyasidan olinadi.
    return con.execute(
        "SELECT * FROM buyurtmalar WHERE uuid = ? AND mijoz_id = ?", (kod, mijoz_id)
    ).fetchone()


def daraja_xavfsiz_api(con):
    # Ochiq API faqat kerakli maydonni beradi — identifikatorlar chiqmaydi
    return con.execute("SELECT mahsulot FROM buyurtmalar ORDER BY id DESC").fetchall()


HANDLERS = {
    "oson": daraja_oson,
    "orta": daraja_orta,
    "qiyin": daraja_qiyin,
    "xavfsiz": daraja_xavfsiz,
}
API_HANDLERS = {
    "oson": daraja_xavfsiz_api,
    "orta": daraja_xavfsiz_api,
    "qiyin": daraja_qiyin_api,
    "xavfsiz": daraja_xavfsiz_api,
}
# Buyurtma havolasida ishlatiladigan identifikator
HAVOLA = {
    "oson": lambda b: str(b["id"]),
    "orta": lambda b: base64.urlsafe_b64encode(str(b["id"]).encode()).decode(),
    "qiyin": lambda b: b["uuid"],
    "xavfsiz": lambda b: b["uuid"],
}

HINTS = {
    "oson": [
        "Buyurtmangizni oching va brauzerning manzil qatoriga qarang.",
        "Sizning buyurtmalaringiz raqamlari orasida bo'sh joy bor. U raqamlar kimniki?",
        "Manzildagi raqamni bittaga o'zgartirib ko'ring: server egasini tekshiradimi?",
    ],
    "orta": [
        "Manzildagi kod tasodifiyga o'xshaydi, lekin ikki buyurtmangizning kodi juda o'xshash.",
        "Bu shifrlash emas, kodlash: base64. Uni kalitsiz ochish mumkin.",
        "Terminalda: echo MTA0MQ== | base64 -d — keyin boshqa raqamni qayta kodlang (echo -n ... | base64).",
    ],
    "qiyin": [
        "UUID ni taxmin qilib bo'lmaydi. Lekin ilova uni boshqa joyda oshkor qilmayaptimi?",
        "DevTools → Network: sahifa yuklanganda qanday so'rovlar ketyapti?",
        "\"Hozirgina sotib olindi\" vidjeti faqat nomni ko'rsatadi, lekin API javobida nimalar bor?",
        "/modul/idor/api/buyurtmalar/oxirgi javobidagi begona UUID ni /buyurtma/<uuid> ga qo'ying.",
    ],
    "xavfsiz": [
        "Bu darajada hujum ishlamaydi. Qiyin darajada topilgan UUID ni shu yerda ochib ko'ring.",
        "SQL so'rovdagi farqqa qarang: AND mijoz_id = ? — egalik har so'rovda tekshiriladi.",
        "Begona va mavjud bo'lmagan buyurtma bir xil 404 qaytaradi: mavjudligi ham oshkor bo'lmaydi.",
    ],
}


def _lab(level):
    flag = core.make_flag(session["user_id"], MODULE, level) if level in core.SOLVABLE_LEVELS else "—"
    return lab_db(flag, session["user_id"])


def _sahifa(buyurtma=None, error=None):
    level = core.current_level()
    con = _lab(level)
    try:
        rows = con.execute("SELECT * FROM buyurtmalar WHERE mijoz_id = ?", (SIZ,)).fetchall()
    finally:
        con.close()
    source = inspect.getsource(HANDLERS[level])
    if level in ("qiyin", "xavfsiz"):
        source += "\n\n" + inspect.getsource(API_HANDLERS[level])
    return render_template(
        "idor.html",
        module=MODULE,
        buyurtmalar=[(HAVOLA[level](b), b["mahsulot"], b["narx"]) for b in rows],
        buyurtma=buyurtma,
        error=error,
        hints=HINTS[level],
        source=source,
        solved=core.solved_levels(session["user_id"], MODULE),
    )


@bp.route("/")
@core.login_required
def index():
    return _sahifa()


@bp.route("/buyurtma/<kod>")
@core.login_required
def buyurtma(kod):
    level = core.current_level()
    con = _lab(level)
    try:
        row = HANDLERS[level](con, SIZ, kod)
        ism = row and con.execute("SELECT ism FROM mijozlar WHERE id = ?", (row["mijoz_id"],)).fetchone()[0]
    except Exception:  # noto'g'ri raqam yoki base64
        row = None
    finally:
        con.close()
    if row is None:
        return _sahifa(error="Buyurtma topilmadi."), 404
    return _sahifa(buyurtma={**dict(row), "egasi": ism})


@bp.route("/api/buyurtmalar/oxirgi")
@core.login_required
def oxirgi():
    level = core.current_level()
    con = _lab(level)
    try:
        rows = API_HANDLERS[level](con)
    finally:
        con.close()
    return jsonify([dict(r) for r in rows])
