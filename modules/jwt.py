"""JWT laboratoriyasi — Universitet API.

JWT (HS256) standart kutubxona bilan qo'lda yozilgan: talaba mexanizmni to'liq ko'radi.

Izolyatsiya: kalitlar platforma SECRET_KEY sidan HMAC orqali hosil qilinadi (kalitning o'zi
oshkor bo'lmaydi), kalit "fayllari" — xotiradagi lug'at, platforma sessiyasiga aloqasi yo'q.
"""
import base64
import hashlib
import hmac
import inspect
import json
import os
import posixpath
import time

from flask import Blueprint, current_app, jsonify, render_template, request, session

import core

bp = Blueprint("jwt", __name__, url_prefix="/modul/jwt")
MODULE = "jwt"

MAX_TOKEN = 2000
MUDDAT = 60 * 60
ASOSIY = "/kalitlar/asosiy.key"

with open(os.path.join(core.BASE_DIR, "static", "jwt", "sirlar.txt"), encoding="utf-8") as _f:
    SIRLAR = _f.read().split()


class TokenXato(Exception):
    pass


# ------------------------------------------------------------- JWT mexanizmi

def b64url(baytlar):
    return base64.urlsafe_b64encode(baytlar).rstrip(b"=").decode()


def b64url_och(matn):
    return base64.b64decode(matn + "=" * (-len(matn) % 4), altchars=b"-_", validate=True)


def imzo(matn, kalit):
    return b64url(hmac.new(kalit, matn.encode(), hashlib.sha256).digest())


def yarat(header, payload, kalit):
    """token = base64url(header) . base64url(payload) . base64url(HMAC-SHA256)"""
    matn = ".".join(b64url(json.dumps(q, separators=(",", ":")).encode()) for q in (header, payload))
    return matn + "." + imzo(matn, kalit)


def ajrat(token):
    """(header, payload, imzolangan matn, imzo). Imzo hali TEKSHIRILMAGAN."""
    try:
        h, p, s = token.split(".")
        header, payload = json.loads(b64url_och(h)), json.loads(b64url_och(p))
    except (ValueError, RecursionError):
        raise TokenXato("Token tuzilishi noto'g'ri.")
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise TokenXato("Token tuzilishi noto'g'ri.")
    return header, payload, f"{h}.{p}", s


def imzo_togri(matn, s, kalit):
    return hmac.compare_digest(imzo(matn, kalit).encode(), s.encode())


# ------------------------------------------------------------------ Kalitlar

def _hosila(user_id, nom):
    key = current_app.config["SECRET_KEY"].encode()
    return hmac.new(key, f"jwt-lab:{user_id}:{nom}".encode(), hashlib.sha256).digest()


def kuchsiz_sir(user_id):
    return SIRLAR[int.from_bytes(_hosila(user_id, "kuchsiz"), "big") % len(SIRLAR)]


def kalit_fayllari(user_id, level):
    """Soxta kalit fayllari: yo'l → tarkib."""
    asosiy = kuchsiz_sir(user_id).encode() if level == "orta" else _hosila(user_id, level)
    return {
        ASOSIY: asosiy,
        "/dev/null": b"",
        "/sayt/robots.txt": b"User-agent: *\nDisallow: /admin\n",
    }


# ---------------------------------------------------------------- Darajalar
# Har bir funksiya talabaga "Manba kodni ko'rish" tugmasi orqali ko'rsatiladi.

def daraja_oson(token, kalitlar):
    header, payload, matn, s = ajrat(token)
    # Algoritmni tokenning o'zi aytadi; "none" — imzosiz token
    if str(header.get("alg")).lower() == "none":
        return payload
    if header.get("alg") != "HS256" or not imzo_togri(matn, s, kalitlar["/kalitlar/asosiy.key"]):
        raise TokenXato("Imzo noto'g'ri.")
    return payload


def daraja_orta(token, kalitlar):
    header, payload, matn, s = ajrat(token)
    # "Himoya": faqat HS256. Lekin kalit — oddiy so'z (lug'atda bor)
    if header.get("alg") != "HS256" or not imzo_togri(matn, s, kalitlar["/kalitlar/asosiy.key"]):
        raise TokenXato("Imzo noto'g'ri.")
    return payload


def daraja_qiyin(token, kalitlar):
    header, payload, matn, s = ajrat(token)
    if header.get("alg") != "HS256":
        raise TokenXato("Faqat HS256 qabul qilinadi.")
    # "Himoya": kuchli kalit. Kalitlar almashib turgani uchun fayl nomi kid headerida
    yol = posixpath.normpath("/kalitlar/" + str(header.get("kid", "asosiy.key")))
    if yol not in kalitlar:
        raise TokenXato("Kalit fayli topilmadi.")
    if not imzo_togri(matn, s, kalitlar[yol]):
        raise TokenXato("Imzo noto'g'ri.")
    return payload


def daraja_xavfsiz(token, kalitlar):
    header, payload, matn, s = ajrat(token)
    # To'g'ri yechim: algoritm va kalitni SERVER belgilaydi (header'dagi kid e'tiborga
    # olinmaydi), kalit 256 bit tasodifiy, muddat (exp) majburiy.
    if header.get("alg") != "HS256" or not imzo_togri(matn, s, kalitlar["/kalitlar/asosiy.key"]):
        raise TokenXato("Imzo noto'g'ri.")
    exp = payload.get("exp")
    if type(exp) is not int or exp <= time.time():
        raise TokenXato("Token muddati o'tgan.")
    return payload


HANDLERS = {
    "oson": daraja_oson,
    "orta": daraja_orta,
    "qiyin": daraja_qiyin,
    "xavfsiz": daraja_xavfsiz,
}

HINTS = {
    "oson": [
        "Token nuqta bilan uch qismga bo'lingan. Birinchi ikkitasi — oddiy base64url, shifrlanmagan.",
        "Payload'dagi rol ni admin qilsangiz, imzo mos kelmaydi. Lekin imzoni tekshirish shartmi — buni kim hal qiladi?",
        "Header'da alg ni none qiling, imzo qismini bo'sh qoldiring (oxiridagi nuqta qolsin).",
    ],
    "orta": [
        "Endi imzo tekshiriladi. HS256 — HMAC-SHA256: kalitni bilgan odam istalgan tokenni imzolaydi.",
        "Sizda haqiqiy token bor: kalitni taxmin qilib, imzo mos kelishini kompyuteringizda tekshirish mumkin.",
        "Sirlar lug'atini yuklab oling va har bir so'z bilan hmac.new(sir, b\"header.payload\", \"sha256\") ni hisoblang.",
        "Topilgan kalit bilan rol: admin payload'ini qayta imzolang.",
    ],
    "qiyin": [
        "Header'dagi kid maydoniga qarang: server kalit faylini shu nom bo'yicha ochadi.",
        "kid yo'lga tekshiruvsiz qo'shiladi. ../ yozsangiz-chi?",
        "Sizga tarkibi ma'lum fayl kerak. Linux'da har doim bo'sh bo'lgan fayl — /dev/null.",
        "kid: ../dev/null bilan bo'sh kalitda (b\"\") imzolang.",
    ],
    "xavfsiz": [
        "Bu darajada hujum ishlamaydi. Oldingi tokenlaringizni yuborib ko'ring.",
        "alg va kid — foydalanuvchi boshqaradigan ma'lumot. Server ularga qarab qaror qabul qilmasligi kerak.",
        "Kalit tasodifiy 256 bit: lug'at yordam bermaydi. exp esa o'g'irlangan token umrini cheklaydi.",
    ],
}


def _talaba_tokeni(user_id, level):
    header = {"alg": "HS256", "typ": "JWT"}
    if level in ("qiyin", "xavfsiz"):
        header["kid"] = "asosiy.key"
    payload = {"sub": "talaba", "rol": "talaba", "exp": int(time.time()) + MUDDAT}
    return yarat(header, payload, kalit_fayllari(user_id, level)[ASOSIY])


def _tekshir(token):
    """API javobi: (lug'at, HTTP kod)."""
    level, user_id = core.current_level(), session["user_id"]
    if len(token) > MAX_TOKEN:
        return {"xato": "Token juda uzun."}, 401
    try:
        payload = HANDLERS[level](token, kalit_fayllari(user_id, level))
    except TokenXato as exc:
        return {"xato": str(exc)}, 401
    javob = {"foydalanuvchi": str(payload.get("sub", ""))[:50], "rol": str(payload.get("rol", ""))[:50]}
    if payload.get("rol") == "admin" and level in core.SOLVABLE_LEVELS:
        javob["flag"] = core.make_flag(user_id, MODULE, level)
    return javob, 200


@bp.route("/", methods=["GET", "POST"])
@core.login_required
def index():
    level = core.current_level()
    token = request.form.get("token", "").strip()
    javob = None
    if request.method == "POST":
        javob = json.dumps(_tekshir(token)[0], ensure_ascii=False, indent=2)
    return render_template(
        "jwt.html",
        module=MODULE,
        oz_token=_talaba_tokeni(session["user_id"], level),
        token=token[:MAX_TOKEN],
        max_token=MAX_TOKEN,
        javob=javob,
        hints=HINTS[level],
        source="\n\n".join(inspect.getsource(f) for f in (HANDLERS[level], b64url, b64url_och, imzo, yarat, ajrat,
                                                           imzo_togri)),
        solved=core.solved_levels(session["user_id"], MODULE),
    )


@bp.route("/api/men")
@core.login_required
def api_men():
    sxema, _, token = request.headers.get("Authorization", "").partition(" ")
    if sxema != "Bearer":
        return jsonify({"xato": "Authorization: Bearer <token> kerak."}), 401
    javob, kod = _tekshir(token.strip())
    return jsonify(javob), kod
