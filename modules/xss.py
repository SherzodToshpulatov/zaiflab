"""XSS laboratoriyasi — BozorUz mahsulot sharhlari.

Izolyatsiya:
- zaif sahifa alohida sandbox iframe ichida (srcdoc) ochiladi: talabaning skripti
  platforma cookie'si, DOM'i va sahifalariga yeta olmaydi;
- iframe asosiy sahifaning CSP'sini meros oladi: tashqi manzilga so'rov yuborilmaydi;
- sharhlar alohida data/lab_xss.db faylida, har bir talabaga (user_id) alohida saqlanadi.

Flag oddiy sahifada umuman yo'q. "Admin bot" sahifani ko'rganda server chiqqan HTML'ni
tahlil qiladi va window.ADMIN_FLAG ni faqat payload bajariladigan bo'lsa qo'shadi.
"""
import inspect
import json
import os
import re
import sqlite3
from contextlib import closing
from html.parser import HTMLParser

from flask import Blueprint, make_response, render_template, render_template_string, request, session

import core

bp = Blueprint("xss", __name__, url_prefix="/modul/xss")
MODULE = "xss"

MAX_SHARH = 10
MAX_UZUNLIK = 150  # bitta sharh, belgi
MAX_QIDIRUV = 500

# Zaif darajalar siyosati: inline skript ishlaydi, lekin tashqariga so'rov yo'q
CSP_ZAIF = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
            "connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'self'")


# ---------------------------------------------------------------- Darajalar
# Har bir funksiya talabaga "Manba kodni ko'rish" tugmasi orqali ko'rsatiladi.

def daraja_oson(sharhlar, form):
    q = form.get("q", "")
    html = "<p>Qidiruv natijasi: <b>" + q + "</b></p><h3>Sharhlar</h3>"
    for sharh in sharhlar:
        html += "<p class='sharh'>" + sharh + "</p>"
    return html, CSP_ZAIF


def daraja_orta(sharhlar, form):
    # "Himoya": <script> teglarini olib tashlaymiz
    def tozala(matn):
        return re.sub(r"</?\s*script[^>]*>", "", matn, flags=re.IGNORECASE)

    q = tozala(form.get("q", ""))
    html = "<p>Qidiruv natijasi: <b>" + q + "</b></p><h3>Sharhlar</h3>"
    for sharh in sharhlar:
        html += "<p class='sharh'>" + tozala(sharh) + "</p>"
    return html, CSP_ZAIF


def daraja_qiyin(sharhlar, form):
    # "Himoya": < va > belgilarini zararsizlantiramiz — yangi teg ochib bo'lmaydi
    def tozala(matn):
        return matn.replace("<", "&lt;").replace(">", "&gt;")

    q = tozala(form.get("q", ""))
    html = '<p>Qidiruv: <input name="q" value="' + q + '"></p><h3>Sharhlar</h3>'
    for sharh in sharhlar:
        html += "<p class='sharh'>" + tozala(sharh) + "</p>"
    return html, CSP_ZAIF


def daraja_xavfsiz(sharhlar, form):
    # To'g'ri yechim: 1) Jinja autoescape < > & " ' belgilarini HTML kontekstida zararsizlantiradi.
    # 2) CSP: escape unutilgan taqdirda ham inline skript va event handler'lar bajarilmaydi.
    html = render_template_string(
        '<p>Qidiruv: <input name="q" value="{{ q }}"></p><p>Natija: <b>{{ q }}</b></p>'
        "<h3>Sharhlar</h3>{% for s in sharhlar %}<p class='sharh'>{{ s }}</p>{% endfor %}",
        q=form.get("q", ""), sharhlar=sharhlar,
    )
    csp = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
           "connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'self'")
    return html, csp


HANDLERS = {
    "oson": daraja_oson,
    "orta": daraja_orta,
    "qiyin": daraja_qiyin,
    "xavfsiz": daraja_xavfsiz,
}

BOT_QOIDASI = ("Bot qoidasi: payload ADMIN_FLAG o'zgaruvchisiga ochiq murojaat qilishi kerak — "
               "yashirilgan (atob, eval) kod hisobga olinmaydi.")

HINTS = {
    "oson": [
        "Qidiruvga <b>salom</b> yozing. Matn qalin chiqdimi? Demak, HTML escape qilinmayapti.",
        "Bu Reflected XSS: <script>alert(1)</script>. Xuddi shuni sharhga yozsangiz — Stored XSS.",
        "Flag adminning sahifasidagi window.ADMIN_FLAG o'zgaruvchisida. " + BOT_QOIDASI,
        "<script>alert(window.ADMIN_FLAG)</script> yozing va \"Admin botni chaqirish\" tugmasini bosing.",
    ],
    "orta": [
        "<script> teglari olib tashlanadi. Lekin JavaScript faqat <script> ichida ishlaydimi?",
        "HTML teglarida hodisa atributlari bor: onerror, onload, onfocus...",
        "Mavjud bo'lmagan rasm xato beradi: <img src=x onerror=\"alert(window.ADMIN_FLAG)\">",
        BOT_QOIDASI,
    ],
    "qiyin": [
        "< va > ishlamaydi. Manba kodga qarang: qidiruv so'zi endi qayerga chiqyapti?",
        "So'z value=\"...\" atributi ichida. Qo'shtirnoq ( \" ) yozsangiz, atribut yopiladi.",
        "Yangi teg shart emas — shu <input> ning o'ziga hodisa atributi qo'shing.",
        "autofocus va onfocus birga ishlasa, hech kim bosmasa ham kod bajariladi. " + BOT_QOIDASI,
    ],
    "xavfsiz": [
        "Bu darajada hujum ishlamaydi. Oldingi darajalar payload'larini sinab, natijani solishtiring.",
        "Manba kodda {{ q }} — Jinja autoescape. Qo'shtirnoq ham escape qilinadi, shuning uchun atribut yopilmaydi.",
        "DevTools → Network: Content-Security-Policy headerida script-src 'self' — inline skript taqiqlangan.",
    ],
}


# ---------------------------------------------------------------- Admin bot

class _KodQidiruvchi(HTMLParser):
    """HTML ichidan brauzer bajaradigan JavaScript kodlarini yig'adi."""

    # Ichidagi HTML bajarilmaydigan teglar
    MATNLI = {"textarea", "title", "template", "noscript", "noembed", "noframes", "xmp", "style", "iframe"}
    JS_TURLARI = {"", "module", "text/javascript", "application/javascript"}
    # Hodisa o'zi yuz berishi (yoki bot bosishi) uchun kerakli teg / atribut
    ONERROR = {"img", "audio", "video", "input"}
    ONLOAD = {"body", "svg", "iframe"}
    KLIK = {"onclick", "onmouseover", "onmouseenter", "onmousemove", "onpointerover",
            "onpointerenter", "onmousedown", "onpointerdown"}

    def __init__(self):
        super().__init__()
        self.kodlar, self._matnli, self._script = [], None, None

    def handle_starttag(self, tag, attrs):
        if self._matnli or self._script is not None:
            return
        a = {}
        for nom, qiymat in attrs:
            a.setdefault(nom, qiymat or "")  # takror atributda brauzer birinchisini oladi
        if tag == "script":
            js = a.get("type", "").strip().lower() in self.JS_TURLARI and "src" not in a
            self._script = [] if js else None
            if not js:
                self._matnli = "script"
            return
        for nom, kod in a.items():
            if self._hodisa_ishlaydi(tag, nom, a):
                self.kodlar.append(kod)
        havola = a.get({"a": "href", "iframe": "src"}.get(tag, ""), "")
        havola = re.sub(r"[\x00-\x20]", "", havola)
        if havola.lower().startswith("javascript:"):
            self.kodlar.append(havola)
        if tag in self.MATNLI:
            self._matnli = tag

    def _hodisa_ishlaydi(self, tag, nom, a):
        if nom == "onerror":
            return tag in self.ONERROR and "src" in a and (tag != "input" or a.get("type", "").lower() == "image")
        if nom == "onload":
            return tag in self.ONLOAD
        if nom in ("onfocus", "onfocusin"):
            return "autofocus" in a and (tag in {"input", "select", "button", "textarea"}
                                         or "tabindex" in a or "contenteditable" in a)
        if nom == "ontoggle":
            return tag == "details" and "open" in a
        return nom in self.KLIK

    def handle_data(self, data):
        if self._script is not None:
            self._script.append(data)

    def handle_endtag(self, tag):
        if self._script is not None and tag == "script":
            self.kodlar.append("".join(self._script))
            self._script = None
        elif tag == self._matnli:
            self._matnli = None


def bajariladigan_kodlar(html):
    parser = _KodQidiruvchi()
    try:
        parser.feed(html)
    except (AssertionError, ValueError):  # buzuq HTML tahlilchini to'xtatsa, topilganlari yetadi
        pass
    return parser.kodlar


# Admin harakatlari: brauzer sandbox iframe ichida autofocus'ni bloklaydi, shuning uchun
# fokus, bosish va kursorni olib o'tishni bot o'zi hodisa yuborib bajaradi.
# javascript: havolaning kodi ham bosilgandagidek ishga tushiriladi.
BOT_JS = """addEventListener("load", () => {
  const yubor = (el, nom) => el.dispatchEvent(new Event(nom));
  for (const el of document.querySelectorAll("*")) {
    if (el.hasAttribute("autofocus")) { yubor(el, "focus"); yubor(el, "focusin"); }
    for (const nom of %s) if (el.hasAttribute("on" + nom)) yubor(el, nom);
    if (el.protocol === "javascript:") {
      const js = document.createElement("script");
      js.textContent = decodeURIComponent(el.href.slice("javascript:".length));
      document.body.append(js);
    }
  }
});""" % json.dumps(sorted(n[2:] for n in _KodQidiruvchi.KLIK))


def admin_bot(html, csp, flag):
    """Admin sahifani ko'radi. (admin ko'rgan HTML, natija matni) qaytaradi."""
    if "script-src 'self' 'unsafe-inline'" not in csp:
        return html, "Admin sahifani ko'rdi. CSP inline skriptlarni taqiqlagan — hech narsa bajarilmadi."
    kodlar = bajariladigan_kodlar(html)
    if not kodlar:
        return html, "Admin sahifani ko'rdi. Hech qanday skript bajarilmadi."
    if not any("ADMIN_FLAG" in kod for kod in kodlar):
        return html, "Skript bajarildi, lekin ADMIN_FLAG ga ochiq murojaat topilmadi. " + BOT_QOIDASI
    admin_html = "<script>window.ADMIN_FLAG = " + json.dumps(flag) + ";\n" + BOT_JS + "</script>" + html
    return admin_html, "Skript admin brauzerida bajarildi! Natija yuqoridagi oynada."


# ---------------------------------------------------------------- Sharhlar

def sharh_db():
    """Lab'ning alohida bazasi (platform.db EMAS)."""
    db = sqlite3.connect(os.path.join(core.DATA_DIR, "lab_xss.db"), timeout=10, isolation_level=None)
    db.execute("CREATE TABLE IF NOT EXISTS sharhlar "
               "(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, matn TEXT NOT NULL)")
    return db


def sharhlar_ol(user_id):
    with closing(sharh_db()) as db:
        rows = db.execute("SELECT matn FROM sharhlar WHERE user_id = ? ORDER BY id", (user_id,)).fetchall()
    return [r[0] for r in rows]


def sharh_qosh(user_id, matn):
    """Sharhni qo'shadi; MAX_SHARH dan oshsa eng eskilarini o'chiradi."""
    matn = matn.strip()[:MAX_UZUNLIK]
    if not matn:
        return
    with closing(sharh_db()) as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("INSERT INTO sharhlar (user_id, matn) VALUES (?, ?)", (user_id, matn))
        db.execute("DELETE FROM sharhlar WHERE user_id = ? AND id NOT IN "
                   "(SELECT id FROM sharhlar WHERE user_id = ? ORDER BY id DESC LIMIT ?)",
                   (user_id, user_id, MAX_SHARH))
        db.execute("COMMIT")


def sharhlar_tozala(user_id):
    with closing(sharh_db()) as db:
        db.execute("DELETE FROM sharhlar WHERE user_id = ?", (user_id,))


@bp.route("/", methods=["GET", "POST"])
@core.login_required
def index():
    level = core.current_level()
    handler = HANDLERS[level]
    flag = core.make_flag(session["user_id"], MODULE, level) if level in core.SOLVABLE_LEVELS else "—"

    amal = request.form.get("amal", "qidiruv")
    if request.method == "POST" and amal == "sharh":
        sharh_qosh(session["user_id"], request.form.get("sharh", ""))
    elif request.method == "POST" and amal == "tozalash":
        sharhlar_tozala(session["user_id"])
    sharhlar = sharhlar_ol(session["user_id"])

    q = request.form.get("q", "")[:MAX_QIDIRUV]
    sahna, csp = handler(sharhlar, {"q": q})
    bot = None
    if request.method == "POST" and amal == "bot":
        sahna, bot = admin_bot(sahna, csp, flag)

    resp = make_response(render_template(
        "xss.html",
        module=MODULE,
        sahna=sahna,
        bot=bot,
        q=q,
        soni=len(sharhlar),
        max_sharh=MAX_SHARH,
        max_uzunlik=MAX_UZUNLIK,
        max_qidiruv=MAX_QIDIRUV,
        hints=HINTS[level],
        bot_qoidasi=BOT_QOIDASI,
        source=inspect.getsource(handler),
        solved=core.solved_levels(session["user_id"], MODULE),
    ))
    resp.headers["Content-Security-Policy"] = csp
    return resp
