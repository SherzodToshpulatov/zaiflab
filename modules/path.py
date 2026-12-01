"""Path Traversal laboratoriyasi — Universitet portali, hujjat yuklab olish.

Izolyatsiya: haqiqiy fayl tizimi ishlatilmaydi. Fayl daraxti — xotiradagi lug'at (yo'l → matn),
shuning uchun ../ qancha yozilmasin, platforma fayllari va secret.key ga chiqib bo'lmaydi.
"""
import inspect
import posixpath
from urllib.parse import unquote

from flask import Blueprint, render_template, request, session

import core

bp = Blueprint("path", __name__, url_prefix="/modul/path")
MODULE = "path"

ILDIZ = "/srv/portal/hujjatlar"
FLAG_YOLI = "/srv/portal/maxfiy/flag.txt"
MAX_YOL = 300


class SoxtaFS:
    def __init__(self, flag):
        self._fayllar = {
            f"{ILDIZ}/dars-jadvali.txt": "Dushanba: Kriptografiya\nSeshanba: Veb-xavfsizlik\nChorshanba: Tarmoqlar\n",
            f"{ILDIZ}/ariza-namunasi.txt": "Dekanga ariza namunasi\n\nMen, ____, ...\n",
            f"{ILDIZ}/qoidalar.txt": "Kutubxonadan foydalanish qoidalari\n1. Kitoblarni o'z vaqtida qaytaring.\n",
            FLAG_YOLI: f"MAXFIY HUJJAT\n{flag}\n",
            "/srv/portal/app.conf": "# portal sozlamalari\nmaxfiy_papka = /srv/portal/maxfiy\nmaxfiy_fayl = flag.txt\n",
            "/etc/passwd": "root:x:0:0:root:/root:/bin/sh\nportal:x:1000:1000::/srv/portal:/usr/sbin/nologin\n",
        }

    def oqi(self, yol):
        """open(yol).read() o'rnida. Yo'l operatsion tizimdagidek soddalashtiriladi."""
        yol = "/" + posixpath.normpath(yol).lstrip("/")
        if yol not in self._fayllar:
            raise ValueError("Hujjat topilmadi.")
        return self._fayllar[yol]

    def hujjatlar(self):
        return sorted(posixpath.basename(f) for f in self._fayllar if f.startswith(ILDIZ + "/"))


# ---------------------------------------------------------------- Darajalar
# Har bir funksiya talabaga "Manba kodni ko'rish" tugmasi orqali ko'rsatiladi.

def daraja_oson(fs, fayl):
    return fs.oqi("/srv/portal/hujjatlar/" + fayl)


def daraja_orta(fs, fayl):
    # "Himoya": ../ ni olib tashlaymiz
    fayl = fayl.replace("../", "")
    return fs.oqi("/srv/portal/hujjatlar/" + fayl)


def daraja_qiyin(fs, fayl):
    # "Himoya": .. va / umuman taqiqlanadi...
    if ".." in fayl or "/" in fayl:
        raise ValueError("Taqiqlangan yo'l!")
    # ...fayl nomlarida bo'sh joy va kirill harflari bo'lgani uchun keyin URL-dekod qilamiz
    return fs.oqi("/srv/portal/hujjatlar/" + unquote(fayl))


def daraja_xavfsiz(fs, fayl):
    # To'g'ri yechim: avval dekod, keyin yo'lni soddalashtirish va FAQAT SHUNDAN KEYIN
    # natija ruxsat etilgan papka ichida ekanini tekshirish.
    yol = posixpath.normpath(posixpath.join(ILDIZ, unquote(fayl)))
    if not yol.startswith(ILDIZ + "/"):
        raise ValueError("Hujjat topilmadi.")
    return fs.oqi(yol)


HANDLERS = {
    "oson": daraja_oson,
    "orta": daraja_orta,
    "qiyin": daraja_qiyin,
    "xavfsiz": daraja_xavfsiz,
}

HINTS = {
    "oson": [
        "Hujjatni oching va manzil qatoridagi fayl parametriga qarang.",
        "../ bir papka yuqoriga chiqaradi. Portal sozlamalari: ../app.conf",
        "Sozlamalarda maxfiy papka va fayl nomi yozilgan.",
    ],
    "orta": [
        "../ olib tashlanadi, lekin necha marta? Manba kodga qarang.",
        "O'rtasidan ../ olib tashlansa, qolgan qismlar yana ../ hosil qiladigan satr o'ylab toping.",
        "....// dan ../ olib tashlansa nima qoladi?",
    ],
    "qiyin": [
        "Tekshiruv va dekodlash qaysi tartibda bajarilyapti?",
        ". belgisi URL-encoding'da %2e, / esa %2f.",
        "Qo'lda kiritish maydoniga %2e%2e%2f... yozing: tekshiruv paytida unda .. ham, / ham yo'q.",
        "Manzil qatorida yozsangiz, brauzer bir marta o'zi dekod qilinadi — % ni %25 deb yozing (%252e%252e%252f).",
    ],
    "xavfsiz": [
        "Bu darajada hujum ishlamaydi. Oldingi payload'larni sinab ko'ring.",
        "Taqiqlangan belgilar qidirilmaydi: yakuniy yo'l hisoblanib, papka ichida ekani tekshiriladi.",
        "Tartib muhim: dekod → normpath → tekshiruv. Qiyin darajada tekshiruv dekoddan oldin edi.",
    ],
}


@bp.route("/")
@core.login_required
def index():
    level = core.current_level()
    handler = HANDLERS[level]
    flag = core.make_flag(session["user_id"], MODULE, level) if level in core.SOLVABLE_LEVELS else "—"

    fs = SoxtaFS(flag)
    matn, error = None, None
    fayl = request.args.get("fayl", "")[:MAX_YOL]
    if fayl:
        try:
            matn = handler(fs, fayl)
        except ValueError as exc:
            error = str(exc)

    return render_template(
        "path.html",
        module=MODULE,
        hujjatlar=fs.hujjatlar(),
        fayl=fayl,
        max_yol=MAX_YOL,
        matn=matn,
        error=error,
        hints=HINTS[level],
        source=inspect.getsource(handler),
        solved=core.solved_levels(session["user_id"], MODULE),
    )
