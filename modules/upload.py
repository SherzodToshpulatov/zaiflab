"""Fayl yuklash laboratoriyasi — Universitet portali, profil rasmi.

Izolyatsiya:
- yuklangan fayl HECH QACHON bajarilmaydi: "PHP" — bir nechta funksiyani taniydigan matn
  simulyatsiyasi, u faqat xotiradagi soxta fayl tizimini (/flag.txt) ko'radi;
- fayl faqat data/lab_upload/ papkasida saqlanadi. Diskdagi nom server tomonidan
  tuziladi — foydalanuvchi bergan nom yo'lga hech qachon qo'shilmaydi;
- har bir talabaga har darajada bitta fayl, 64 KB gacha;
- tarkib brauzerga faqat tekshirilgan rasm turi bilan qaytadi (HTML/SVG sifatida emas).
"""
import inspect
import json
import os
import re
import secrets
import tempfile

from flask import Blueprint, Response, abort, render_template, request, session

import core

bp = Blueprint("upload", __name__, url_prefix="/modul/upload")
MODULE = "upload"

MAX_HAJM = 64 * 1024
MAX_NOM = 80
# Soxta veb-server shu kengaytmali fayllarni PHP deb "bajaradi"
PHP_KENGAYTMALAR = {".php", ".php5", ".phtml", ".phar"}
RASM_TURLARI = {
    ".png": (b"\x89PNG\r\n\x1a\n", "image/png"),
    ".jpg": (b"\xff\xd8\xff", "image/jpeg"),
    ".jpeg": (b"\xff\xd8\xff", "image/jpeg"),
    ".gif": (b"GIF8", "image/gif"),
}


def kengaytma(nom):
    return os.path.splitext(nom)[1].lower()


def rasm_turi(baytlar):
    for sarlavha, tur in RASM_TURLARI.values():
        if baytlar.startswith(sarlavha):
            return tur
    return None


# ---------------------------------------------------------------- Darajalar
# Har bir funksiya talabaga "Manba kodni ko'rish" tugmasi orqali ko'rsatiladi.
# fayl: nom, tur (Content-Type), baytlar. Saqlanadigan nomni qaytaradi.

def daraja_oson(fayl):
    # Hech qanday tekshiruv yo'q
    return fayl["nom"]


def daraja_orta(fayl):
    # "Himoya": faqat rasm turidagi fayllar (Content-Type'ni brauzer yuboradi)
    if not fayl["tur"].startswith("image/"):
        raise ValueError("Faqat rasm yuklash mumkin!")
    return fayl["nom"]


def daraja_qiyin(fayl):
    # "Himoya": tarkib haqiqatan rasm sarlavhasi bilan boshlanishi kerak...
    if rasm_turi(fayl["baytlar"]) is None:
        raise ValueError("Fayl tarkibi rasmga o'xshamaydi!")
    # ...va xavfli kengaytmalar taqiqlangan (katta-kichik harfdan qat'i nazar)
    if kengaytma(fayl["nom"]) in {".php", ".php5", ".phar", ".html", ".svg"}:
        raise ValueError("Bu kengaytma taqiqlangan!")
    return fayl["nom"]


def daraja_xavfsiz(fayl):
    # To'g'ri yechim: 1) kengaytmalar OQ ro'yxati; 2) tarkib shu kengaytmaga mos;
    # 3) nomni server tanlaydi; 4) yuklanganlar papkasida hech narsa bajarilmaydi.
    ext = kengaytma(fayl["nom"])
    if ext not in RASM_TURLARI:
        raise ValueError("Faqat PNG, JPG yoki GIF yuklash mumkin.")
    if not fayl["baytlar"].startswith(RASM_TURLARI[ext][0]):
        raise ValueError("Fayl tarkibi kengaytmasiga mos emas.")
    return secrets.token_hex(16) + ext


HANDLERS = {
    "oson": daraja_oson,
    "orta": daraja_orta,
    "qiyin": daraja_qiyin,
    "xavfsiz": daraja_xavfsiz,
}

HINTS = {
    "oson": [
        "Portal PHP'da ishlaydi. Rasm o'rniga .php fayl yuklasangiz nima bo'ladi?",
        "Yuklangan faylni oching: server uni ko'rsatadimi yoki bajaradimi?",
        "Flag /flag.txt faylida. PHP'da faylni o'qish: readfile yoki system(\"cat ...\").",
        "shell.php ichiga: <?php readfile(\"/flag.txt\"); ?>",
    ],
    "orta": [
        "Server faylning o'zini emas, so'rovdagi Content-Type headerini tekshiradi.",
        "Bu headerni brauzer qo'yadi — demak uni o'zgartirish mumkin (Burp Suite yoki curl).",
        "curl -F \"fayl=@shell.php;type=image/png\" ... — sessiya cookie'sini unutmang.",
    ],
    "qiyin": [
        "Ikki tekshiruv bor: tarkib boshi va kengaytma. Ularni alohida-alohida chetlab o'ting.",
        "Rasm sarlavhasi atigi bir necha bayt. Fayl GIF89a bilan boshlansa-yu, davomida PHP kod bo'lsa?",
        "Kengaytmalar qora ro'yxatda. PHP server yana qaysi kengaytmalarni bajaradi?",
        ".phtml kengaytmasini sinab ko'ring.",
    ],
    "xavfsiz": [
        "Bu darajada hujum ishlamaydi. Qiyin darajadagi faylingizni shu yerda yuklab ko'ring.",
        "Qora ro'yxat o'rniga oq ro'yxat: ruxsat etilmagan hamma narsa taqiqlanadi.",
        "PHP kodli GIF baribir yuklanadi, lekin .gif sifatida saqlanadi — server uni bajarmaydi, nomini ham siz tanlamaysiz.",
    ],
}


# ------------------------------------------------------------- Sandbox saqlash

def _yol(user_id, level):
    # user_id — butun son, level — core.LEVELS dan: foydalanuvchi matni yo'lga tushmaydi
    return os.path.join(core.DATA_DIR, "lab_upload", f"{int(user_id)}_{level}.bin")


def saqla(user_id, level, nom, baytlar):
    yol = _yol(user_id, level)
    os.makedirs(os.path.dirname(yol), exist_ok=True)
    fd, vaqtinchalik = tempfile.mkstemp(dir=os.path.dirname(yol))
    with os.fdopen(fd, "wb") as f:
        f.write(json.dumps({"nom": nom}).encode() + b"\n" + baytlar)
    os.replace(vaqtinchalik, yol)


def yukla(user_id, level):
    """(nom, baytlar) yoki None."""
    try:
        with open(_yol(user_id, level), "rb") as f:
            meta, _, baytlar = f.read().partition(b"\n")
    except FileNotFoundError:
        return None
    return json.loads(meta)["nom"], baytlar


def ochir(user_id, level):
    try:
        os.unlink(_yol(user_id, level))
    except FileNotFoundError:
        pass


def toza_nom(nom):
    """Mijoz yuborgan nomdan faqat fayl nomi qoladi (papkalarsiz)."""
    nom = nom.replace("\\", "/").rsplit("/", 1)[-1]
    if not re.fullmatch(r"[\w .()-]{1,%d}" % MAX_NOM, nom) or not nom.strip(". "):
        raise ValueError("Fayl nomi noto'g'ri: harf, raqam, nuqta va chiziqcha, 80 belgigacha.")
    return nom


# -------------------------------------------------------------- PHP simulyatsiyasi

_CHAQIRUV = re.compile(
    r"\b(readfile|file_get_contents|system|passthru|shell_exec|exec)\s*\(\s*"
    r"(?:\"([^\"\n]{0,100})\"|'([^'\n]{0,100})'|\$_GET\[[\"']?(\w{1,20})[\"']?\])", re.IGNORECASE)


def _buyruq(buyruq, flag):
    """Soxta terminal: haqiqiy shell yo'q, faqat tayyor javoblar."""
    qismlar = buyruq.split()
    if qismlar[:1] == ["cat"] and len(qismlar) == 2:
        return _oqi(qismlar[1], flag)
    return {"ls /": "etc  flag.txt  var", "ls": "index.php  uploads", "id": "uid=33(www-data) gid=33(www-data)",
            "whoami": "www-data", "pwd": "/var/www/portal"}.get(" ".join(qismlar), "sh: buyruq topilmadi")


def _oqi(yol, flag):
    return {"/flag.txt": flag}.get(yol, f"{yol}: bunday fayl yo'q")


def php_simulyatsiya(matn, args, flag):
    """<?php ... ?> bloklaridagi tanish chaqiruvlar natijasini qaytaradi. Kod BAJARILMAYDI."""
    chiqish = []
    for qism in re.split(r"(?=<\?(?:php|=))", matn, flags=re.IGNORECASE):
        m = re.match(r"<\?(?:php|=)", qism, flags=re.IGNORECASE)
        if not m:
            chiqish.append(qism)
            continue
        kod, _, qolgan = qism[m.end():].partition("?>")
        for funksiya, a, b, param in _CHAQIRUV.findall(kod):
            argument = str(args.get(param, ""))[:100] if param else (a or b)
            if funksiya.lower() in ("readfile", "file_get_contents"):
                chiqish.append(_oqi(argument, flag))
            else:
                chiqish.append(_buyruq(argument, flag))
        chiqish.append(qolgan)
    return "".join(chiqish)


# ------------------------------------------------------------------- Sahifalar

def _sahifa(error=None, chiqish=None, status=200):
    level = core.current_level()
    fayl = yukla(session["user_id"], level)
    return render_template(
        "upload.html",
        module=MODULE,
        fayl=fayl and fayl[0],
        rasm=bool(fayl and rasm_turi(fayl[1])),
        hajm=len(fayl[1]) if fayl else 0,
        max_kb=MAX_HAJM // 1024,
        accept="" if level == "oson" else "image/*",
        error=error,
        chiqish=chiqish,
        hints=HINTS[level],
        source=inspect.getsource(HANDLERS[level]),
        solved=core.solved_levels(session["user_id"], MODULE),
    ), status


@bp.route("/", methods=["GET", "POST"])
@core.login_required
def index():
    if request.method != "POST":
        return _sahifa()
    # Forma o'qilishidan OLDIN: hajmi noma'lum yoki katta so'rov diskka ham, xotiraga ham tushmasin
    if request.content_length is None or request.content_length > MAX_HAJM + 4096:
        return _sahifa(error=f"Fayl {MAX_HAJM // 1024} KB dan oshmasin.", status=413)
    level, user_id = core.current_level(), session["user_id"]
    if request.form.get("amal") == "ochir":
        ochir(user_id, level)
        return _sahifa()
    f = request.files.get("fayl")
    if f is None or not f.filename:
        return _sahifa(error="Fayl tanlanmagan.")
    baytlar = f.read(MAX_HAJM + 1)
    if len(baytlar) > MAX_HAJM:
        return _sahifa(error=f"Fayl {MAX_HAJM // 1024} KB dan oshmasin.", status=413)
    try:
        nom = HANDLERS[level]({"nom": toza_nom(f.filename), "tur": f.mimetype, "baytlar": baytlar})
    except ValueError as exc:
        return _sahifa(error=str(exc))
    saqla(user_id, level, nom, baytlar)
    return _sahifa()


@bp.route("/fayl/<nom>")
@core.login_required
def fayl(nom):
    """Soxta veb-server: PHP fayl "bajariladi", rasm ko'rsatiladi, qolgani matn sifatida chiqadi."""
    level, user_id = core.current_level(), session["user_id"]
    saqlangan = yukla(user_id, level)
    if saqlangan is None or saqlangan[0] != nom:
        return _sahifa(error="Fayl topilmadi.", status=404)
    matn = saqlangan[1].decode("latin-1")
    if level != "xavfsiz" and kengaytma(nom) in PHP_KENGAYTMALAR:
        flag = core.make_flag(user_id, MODULE, level)
        return _sahifa(chiqish=php_simulyatsiya(matn, request.args, flag))
    return _sahifa(chiqish=None if rasm_turi(saqlangan[1]) else matn)


@bp.route("/rasm")
@core.login_required
def rasm():
    saqlangan = yukla(session["user_id"], core.current_level())
    tur = saqlangan and rasm_turi(saqlangan[1])
    if not tur:
        abort(404)
    return Response(saqlangan[1], content_type=tur, headers={
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; sandbox",
        "Cache-Control": "no-store",
    })
