"""CSRF laboratoriyasi — TezPay pul o'tkazmasi.

Izolyatsiya:
- hisoblar har so'rovda xotirada (:memory:) yaratiladi;
- talaba yozgan hujum sahifasi hech qayerda render qilinmaydi va saqlanmaydi. "Qurbon" —
  simulyatsiya: HTML tahlil qilinadi va brauzer yuboradigan so'rovlar taqlid qilinadi.
  Haqiqiy HTTP so'rov yuborilmaydi, .test domenlari mavjud emas.
"""
import hashlib
import hmac
import inspect
import re
import sqlite3
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlsplit

from flask import Blueprint, current_app, render_template, request, session

import core
from modules.xss import bajariladigan_kodlar

bp = Blueprint("csrf", __name__, url_prefix="/modul/csrf")
MODULE = "csrf"

TEZPAY = "tezpay.test"
YOVUZ = "yovuz.test"  # talabaga tegishli domen
MANZIL = f"http://{TEZPAY}/otkazma"
SIZ, QURBON = "8600-0007", "8600-0001"  # hisob raqamlari
MAX_HTML = 4000
MAX_SOROV = 10


# ------------------------------------------------------------ Lab ma'lumotlari

def _sir(user_id, nom):
    key = current_app.config["SECRET_KEY"].encode()
    return hmac.new(key, f"csrf-lab:{user_id}:{nom}".encode(), hashlib.sha256).hexdigest()[:32]


def sessiya_id(user_id, hisob):
    return _sir(user_id, f"sessiya:{hisob}")


def csrf_token(user_id, hisob):
    return _sir(user_id, f"token:{hisob}")


def lab_db(user_id):
    con = sqlite3.connect(":memory:")
    con.executescript(
        """
        CREATE TABLE hisoblar (raqam TEXT PRIMARY KEY, egasi TEXT, balans INTEGER);
        CREATE TABLE sessiyalar (id TEXT PRIMARY KEY, hisob TEXT);
        CREATE TABLE tokenlar (token TEXT PRIMARY KEY, sessiya TEXT);
        """
    )
    con.executemany("INSERT INTO hisoblar VALUES (?, ?, ?)",
                    [(SIZ, "Siz", 125_000), (QURBON, "Dilnoza", 9_000_000)])
    for hisob in (SIZ, QURBON):
        con.execute("INSERT INTO sessiyalar VALUES (?, ?)", (sessiya_id(user_id, hisob), hisob))
        con.execute("INSERT INTO tokenlar VALUES (?, ?)", (csrf_token(user_id, hisob), sessiya_id(user_id, hisob)))
    return con


def balans(con, hisob):
    return con.execute("SELECT balans FROM hisoblar WHERE raqam = ?", (hisob,)).fetchone()[0]


def otkaz(con, sorov):
    """Cookie'dagi sessiya egasining hisobidan pul o'tkazadi."""
    row = con.execute("SELECT hisob FROM sessiyalar WHERE id = ?", (sorov["cookie"],)).fetchone()
    if row is None:
        raise ValueError("Avval TezPay'ga kiring (sessiya cookie'si yo'q).")
    kimdan, kimga, summa = row[0], sorov["params"].get("kimga", ""), sorov["params"].get("summa", "")
    if not re.fullmatch(r"[0-9]{1,9}", summa) or not 0 < int(summa) <= balans(con, kimdan):
        raise ValueError("Summa noto'g'ri yoki mablag' yetarli emas.")
    if kimga == kimdan or not con.execute("SELECT 1 FROM hisoblar WHERE raqam = ?", (kimga,)).fetchone():
        raise ValueError("Qabul qiluvchi hisob noto'g'ri.")
    con.execute("UPDATE hisoblar SET balans = balans - ? WHERE raqam = ?", (int(summa), kimdan))
    con.execute("UPDATE hisoblar SET balans = balans + ? WHERE raqam = ?", (int(summa), kimga))
    return f"{kimdan} → {kimga}: {summa} so'm o'tkazildi."


# ---------------------------------------------------------------- Darajalar
# Har bir funksiya talabaga "Manba kodni ko'rish" tugmasi orqali ko'rsatiladi.
# sorov: usul (GET/POST), params, referer, cookie (sessiya)

def daraja_oson(con, sorov):
    # Sessiya cookie'si bo'lsa bas — so'rov qayerdan kelgani tekshirilmaydi
    return otkaz(con, sorov)


def daraja_orta(con, sorov):
    if sorov["usul"] != "POST":
        raise ValueError("Faqat POST ruxsat etilgan.")
    # "Himoya": so'rov bizning saytdan kelganini Referer orqali tekshiramiz
    if "tezpay.test" not in sorov["referer"]:
        raise ValueError("Referer noto'g'ri: so'rov TezPay'dan kelmagan.")
    return otkaz(con, sorov)


def daraja_qiyin(con, sorov):
    if sorov["usul"] != "POST":
        raise ValueError("Faqat POST ruxsat etilgan.")
    # "Himoya": so'rovda server bergan haqiqiy CSRF token bo'lishi shart
    token = sorov["params"].get("csrf_token", "")
    if not con.execute("SELECT 1 FROM tokenlar WHERE token = ?", (token,)).fetchone():
        raise ValueError("CSRF token noto'g'ri.")
    return otkaz(con, sorov)


def daraja_xavfsiz(con, sorov):
    if sorov["usul"] != "POST":
        raise ValueError("Faqat POST ruxsat etilgan.")
    # To'g'ri yechim: 1) token aynan shu sessiyaga bog'langan va doimiy vaqtda solishtiriladi.
    # 2) Sessiya cookie'si SameSite=Strict: boshqa saytdan kelgan so'rovga qo'shilmaydi.
    row = con.execute("SELECT token FROM tokenlar WHERE sessiya = ?", (sorov["cookie"],)).fetchone()
    token = sorov["params"].get("csrf_token", "")
    if row is None or not hmac.compare_digest(token.encode(), row[0].encode()):
        raise ValueError("CSRF token noto'g'ri.")
    return otkaz(con, sorov)


HANDLERS = {
    "oson": daraja_oson,
    "orta": daraja_orta,
    "qiyin": daraja_qiyin,
    "xavfsiz": daraja_xavfsiz,
}
SAMESITE = {"oson": "None", "orta": "None", "qiyin": "None", "xavfsiz": "Strict"}
TOKEN_BOR = ("qiyin", "xavfsiz")

BOT_QOIDASI = ("Bot qoidasi: Dilnoza rasm va iframe manzillarini yuklaydi, formada tugma bo'lsa bosadi, "
               "sahifada submit() chaqirilsa formalar o'zi yuboriladi. fetch va location kabi boshqa JavaScript bajarilmaydi.")

HINTS = {
    "oson": [
        "O'tkazma formasiga qarang: so'rovda hujumchi bilmaydigan biror qiymat bormi?",
        "Server GET so'rovni ham qabul qiladi. Brauzer qaysi teglar uchun o'zi GET yuboradi?",
        "Rasm manzili o'tkazma bo'lsin: <img src=\"http://tezpay.test/otkazma?kimga=...&summa=...\">",
        BOT_QOIDASI,
    ],
    "orta": [
        "Endi faqat POST. Yashirin inputli <form method=\"post\"> va submit() kerak bo'ladi.",
        "Manba kodda Referer qanday tekshirilyapti? \"ichida bor\" va \"teng\" — bir xil emas.",
        "Sahifangiz manzilini o'zingiz tanlaysiz: subdomeningiz nomi tezpay.test bilan boshlanishi mumkin.",
        BOT_QOIDASI,
    ],
    "qiyin": [
        "Token endi bor. O'zingizning o'tkazma formangizdagi csrf_token qiymatini toping (DevTools).",
        "Manba koddagi SQL so'rovga qarang: token kimga berilgani tekshirilyaptimi?",
        "O'z tokeningizni hujum sahifasidagi formaga yashirin input qilib qo'shing.",
        BOT_QOIDASI,
    ],
    "xavfsiz": [
        "Bu darajada hujum ishlamaydi. Qiyin darajadagi sahifangizni shu yerda sinab ko'ring.",
        "Token endi sessiya bo'yicha qidiriladi: sizning tokeningiz Dilnozaning sessiyasiga mos emas.",
        "Ikkinchi qatlam — SameSite=Strict: brauzer boshqa saytdan kelgan so'rovga cookie qo'shmaydi.",
    ],
}


# ---------------------------------------------------------------- Qurbon (bot)

class _Sahifa(HTMLParser):
    """Sahifa yuboradigan so'rovlarni yig'adi: rasm/iframe manzillari va formalar."""

    def __init__(self):
        super().__init__()
        self.manzillar, self.formalar, self._forma = [], [], None
        self.referrer = None

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in reversed(attrs)}
        if tag in ("img", "iframe") and a.get("src"):
            self.manzillar.append(a["src"])
        elif tag == "meta" and a.get("name", "").lower() == "referrer":
            self.referrer = a.get("content", "").strip().lower()
        elif tag == "form" and self._forma is None:
            self._forma = {"action": a.get("action", ""), "params": {}, "tugma": False,
                           "usul": "POST" if a.get("method", "").strip().lower() == "post" else "GET"}
            self.formalar.append(self._forma)
        elif self._forma is not None and tag in ("input", "button"):
            tur = a.get("type", "submit" if tag == "button" else "text").lower()
            if tur in ("submit", "image"):
                self._forma["tugma"] = True
            elif tag == "input" and a.get("name") and tur not in ("button", "reset", "file"):
                self._forma["params"][a["name"]] = a.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form":
            self._forma = None


def sahifa_manzili(host, yol):
    """Talaba faqat o'z domeni (yovuz.test va subdomenlari) ostida sahifa ocha oladi."""
    host = host.strip().lower() or YOVUZ
    if len(host) > 100 or not re.fullmatch(r"(?:[a-z0-9-]+\.)*" + re.escape(YOVUZ), host):
        raise ValueError(f"Domen {YOVUZ} yoki uning subdomeni bo'lishi kerak.")
    return f"http://{host}/{yol.strip().lstrip('/')[:100]}"


def sorovlar(html, manzil):
    """Brauzer shu sahifani ochganda TezPay'ga yuboradigan so'rovlar."""
    parser = _Sahifa()
    try:
        parser.feed(html)
    except (AssertionError, ValueError):  # buzuq HTML
        pass
    avto = any(re.search(r"\.\s*(submit|requestSubmit)\s*\(", kod) for kod in bajariladigan_kodlar(html))
    if parser.referrer == "unsafe-url":
        referer = manzil
    elif parser.referrer in ("no-referrer", "same-origin"):
        referer = ""
    else:  # brauzerlarning standart siyosati: boshqa saytga faqat origin yuboriladi
        referer = f"http://{urlsplit(manzil).netloc}/"

    xom = [("GET", src, None) for src in parser.manzillar]
    xom += [(f["usul"], f["action"], f["params"]) for f in parser.formalar if avto or f["tugma"]]
    natija = []
    for usul, url, params in xom[:MAX_SOROV]:
        try:
            u = urlsplit(urljoin(manzil, url.strip()))
        except ValueError:
            continue
        if (u.scheme, u.netloc, u.path) != ("http", TEZPAY, "/otkazma"):
            continue
        if params is None:
            params = dict(parse_qsl(u.query))
        natija.append({"usul": usul, "params": params, "referer": referer})
    return natija


def qurbon_ochadi(con, level, html, manzil, user_id):
    """Dilnoza TezPay'ga kirgan holda hujum sahifasini ochadi. Server javoblari jurnalini qaytaradi."""
    cookie = None if SAMESITE[level] == "Strict" else sessiya_id(user_id, QURBON)
    jurnal = []
    for sorov in sorovlar(html, manzil):
        try:
            javob = HANDLERS[level](con, {**sorov, "cookie": cookie})
        except ValueError as exc:
            javob = str(exc)
        jurnal.append((sorov["usul"], sorov["referer"] or "—", javob))
    return jurnal


@bp.route("/", methods=["GET", "POST"])
@core.login_required
def index():
    level = core.current_level()
    handler = HANDLERS[level]
    user_id = session["user_id"]

    amal = request.form.get("amal") if request.method == "POST" else None
    html = request.form.get("html", "")[:MAX_HTML]
    xabar = error = jurnal = flag = None
    con = lab_db(user_id)
    try:
        boshida = balans(con, SIZ)
        if amal == "otkaz":
            # Talabaning o'z o'tkazmasi: TezPay sahifasidan, o'z sessiyasi bilan
            xabar = handler(con, {"usul": "POST", "params": request.form.to_dict(), "referer": MANZIL,
                                  "cookie": sessiya_id(user_id, SIZ)})
        elif amal == "hujum":
            manzil = sahifa_manzili(request.form.get("host", ""), request.form.get("yol", ""))
            jurnal = qurbon_ochadi(con, level, html, manzil, user_id)
            if balans(con, SIZ) > boshida and level in core.SOLVABLE_LEVELS:
                flag = core.make_flag(user_id, MODULE, level)
    except ValueError as exc:
        error = str(exc)
    finally:
        mablag = balans(con, SIZ)
        con.close()

    return render_template(
        "csrf.html",
        module=MODULE,
        siz=SIZ,
        qurbon=QURBON,
        balans=mablag,
        token=csrf_token(user_id, SIZ) if level in TOKEN_BOR else None,
        samesite=SAMESITE[level],
        manzil=MANZIL,
        yovuz=YOVUZ,
        max_html=MAX_HTML,
        html=html,
        form=request.form,
        xabar=xabar,
        error=error,
        jurnal=jurnal,
        flag=flag,
        bot_qoidasi=BOT_QOIDASI,
        hints=HINTS[level],
        source=inspect.getsource(handler),
        solved=core.solved_levels(user_id, MODULE),
    )
