"""SQL Injection laboratoriyasi — BozorUz internet do'koni.

Har bir so'rov uchun xotirada (:memory:) yangi baza yaratiladi:
- talaba hech narsani buzib qo'ya olmaydi;
- bazada faqat shu talabaning, shu darajadagi flagi bo'ladi;
- platformaning haqiqiy bazasi (parollar) bu yerdan ko'rinmaydi.
"""
import inspect
import re
import sqlite3

from flask import Blueprint, render_template, request, session

import core

bp = Blueprint("sqli", __name__, url_prefix="/modul/sqli")
MODULE = "sqli"

CATEGORIES = [(1, "Telefonlar"), (2, "Noutbuklar"), (3, "Aksessuarlar")]
PRODUCTS = [
    ("Samsung Galaxy A55", 4_200_000, 1, 1),
    ("Redmi Note 13", 2_900_000, 1, 1),
    ("iPhone 15", 11_500_000, 1, 1),
    ("Lenovo IdeaPad 3", 6_800_000, 2, 1),
    ("ASUS VivoBook 15", 7_300_000, 2, 1),
    ("MacBook Air M3", 16_900_000, 2, 1),
    ("Simsiz quloqchin", 350_000, 3, 1),
    ("Telefon g'ilofi", 60_000, 3, 1),
    ("Powerbank 20000 mAh", 280_000, 3, 1),
    ("[YASHIRIN] Ichki narx-navo ro'yxati", 0, 3, 0),
]


def lab_db(flag):
    con = sqlite3.connect(":memory:")
    con.executescript(
        """
        CREATE TABLE kategoriyalar (id INTEGER PRIMARY KEY, nomi TEXT);
        CREATE TABLE mahsulotlar (id INTEGER PRIMARY KEY, nomi TEXT, narx INTEGER,
                                  kategoriya_id INTEGER, mavjud INTEGER);
        CREATE TABLE xodimlar (id INTEGER PRIMARY KEY, login TEXT, parol_md5 TEXT, lavozim TEXT);
        CREATE TABLE sirlar (id INTEGER PRIMARY KEY, kalit TEXT, qiymat TEXT);
        """
    )
    con.executemany("INSERT INTO kategoriyalar VALUES (?, ?)", CATEGORIES)
    con.executemany(
        "INSERT INTO mahsulotlar (nomi, narx, kategoriya_id, mavjud) VALUES (?, ?, ?, ?)", PRODUCTS
    )
    con.executemany(
        "INSERT INTO xodimlar (login, parol_md5, lavozim) VALUES (?, ?, ?)",
        [
            ("admin", "21232f297a57a5a743894a0e4a801fc3", "Administrator"),
            ("kassir1", "e10adc3949ba59abbe56e057f20f883e", "Kassir"),
        ],
    )
    con.execute("INSERT INTO sirlar (kalit, qiymat) VALUES ('flag', ?)", (flag,))
    return con


# ---------------------------------------------------------------- Darajalar
# Har bir funksiya talabaga "Manba kodni ko'rish" tugmasi orqali ko'rsatiladi.

def daraja_oson(con, form):
    q = form.get("q", "")
    sql = "SELECT nomi, narx FROM mahsulotlar WHERE mavjud = 1 AND nomi LIKE '%" + q + "%'"
    return sql, con.execute(sql).fetchall()


def daraja_orta(con, form):
    kategoriya = form.get("kategoriya", "1")
    # "Himoya": qo'shtirnoqlarni taqiqlaymiz
    if "'" in kategoriya or '"' in kategoriya:
        raise ValueError("Qo'shtirnoq belgilari taqiqlangan!")
    sql = "SELECT nomi, narx FROM mahsulotlar WHERE mavjud = 1 AND kategoriya_id = " + kategoriya
    return sql, con.execute(sql).fetchall()


def daraja_qiyin(con, form):
    q = form.get("q", "")
    # "Himoya": xavfli so'zlarni olib tashlaymiz (katta-kichik harfdan qat'i nazar)
    for soz in ["union", "select", "--", "/*"]:
        q = re.sub(re.escape(soz), "", q, flags=re.IGNORECASE)
    sql = "SELECT nomi, narx FROM mahsulotlar WHERE mavjud = 1 AND nomi LIKE '%" + q + "%'"
    return sql, con.execute(sql).fetchall()


def daraja_xavfsiz(con, form):
    q = form.get("q", "")
    # To'g'ri yechim: parametrlangan so'rov. Foydalanuvchi ma'lumoti hech qachon
    # SQL matniga qo'shilmaydi — baza uni faqat qiymat sifatida qabul qiladi.
    sql = "SELECT nomi, narx FROM mahsulotlar WHERE mavjud = 1 AND nomi LIKE ?"
    return sql, con.execute(sql, ("%" + q + "%",)).fetchall()


HANDLERS = {
    "oson": daraja_oson,
    "orta": daraja_orta,
    "qiyin": daraja_qiyin,
    "xavfsiz": daraja_xavfsiz,
}

HINTS = {
    "oson": [
        "Qidiruvga bitta qo'shtirnoq ( ' ) yozib ko'ring — nima bo'ladi?",
        "Yashirin mahsulotlarni ko'rsatish uchun shartni har doim rost qiling: ' OR 1=1 --",
        "UNION SELECT bilan boshqa jadvaldan ma'lumot olish mumkin. Ustunlar soni 2 ta.",
        "Jadval nomlari: SELECT name, sql FROM sqlite_master",
    ],
    "orta": [
        "Kategoriya ro'yxatdan tanlanadi — lekin so'rovni brauzer DevTools yoki Burp Suite orqali o'zgartirish mumkin.",
        "Bu yerda qiymat raqam sifatida ishlatiladi, qo'shtirnoq kerak emas: 1 OR 1=1",
        "UNION SELECT uchun qo'shtirnoq umuman shart emas — jadval va ustun nomlari qo'shtirnoqsiz yoziladi.",
    ],
    "qiyin": [
        "Filtr so'zlarni faqat BIR MARTA olib tashlaydi. 'ununionion' dan 'union' olib tashlansa nima qoladi?",
        "Izoh belgilari (-- va /*) ham o'chiriladi. So'rovning oxiridagi %' ni boshqacha 'yopish' kerak.",
        "Oxirini LIKE '% bilan tugatib ko'ring.",
    ],
    "xavfsiz": [
        "Bu darajada hujum ishlamaydi. Oldingi darajalardagi payload'larni shu yerda sinab ko'ring.",
        "Manba kodni oson daraja bilan solishtiring: q endi SQL matniga qo'shilmaydi, o'rnida ? turibdi.",
        "Parametrlangan so'rovda baza SQL'ni avval tahlil qiladi, qiymatni keyin oladi. Shuning uchun ' belgisi so'rov tuzilishini o'zgartira olmaydi.",
    ],
}

SHOW_ERRORS = {"oson": True, "orta": True, "qiyin": False, "xavfsiz": False}


@bp.route("/", methods=["GET", "POST"])
@core.login_required
def index():
    level = core.current_level()
    handler = HANDLERS[level]
    flag_level = level if level in core.SOLVABLE_LEVELS else "oson"
    flag = core.make_flag(session["user_id"], MODULE, flag_level) if level != "xavfsiz" else "—"

    results, sql, error = None, None, None
    if request.method == "POST":
        con = lab_db(flag)
        try:
            sql, results = handler(con, request.form)
        except Exception as exc:
            error = str(exc) if SHOW_ERRORS[level] else "Xatolik yuz berdi."
        finally:
            con.close()

    return render_template(
        "sqli.html",
        module=MODULE,
        categories=CATEGORIES,
        results=results,
        sql=sql if level == "oson" else None,  # SQL matni faqat oson darajada ko'rinadi
        error=error,
        form=request.form,
        hints=HINTS[level],
        source=inspect.getsource(handler),
        solved=core.solved_levels(session["user_id"], MODULE),
    )
