"""SSRF laboratoriyasi — BozorUz, URL orqali mahsulot rasmini yuklash.

Izolyatsiya: tarmoq umuman ishlatilmaydi. "Server so'rovi" — xotiradagi alohida mini Flask
ilovani (ichki) WSGI orqali to'g'ridan-to'g'ri chaqirish. U hech qanday portni tinglamaydi,
platforma ilovasiga ulanmagan, /ichki/... manzillari brauzerdan ochilmaydi. Nomlar soxta
jadvaldan olinadi (DNS yo'q), jadvalda yo'q manzilga "ulanib bo'lmadi" qaytadi.
"""
import inspect
import ipaddress
import re
from urllib.parse import urlsplit

from flask import Blueprint, Flask, render_template, request, session

import core

bp = Blueprint("ssrf", __name__, url_prefix="/modul/ssrf")
MODULE = "ssrf"

RASM_HOST = "rasm.bozoruz.test"
MAX_URL = 300
DNS = {"localhost": "127.0.0.1", "ichki-api": "10.0.0.5", RASM_HOST: "203.0.113.10"}
ICHKI_TARMOQLAR = [ipaddress.ip_network(t) for t in
                   ("0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16")]
SERVISLAR = {"127.0.0.1": "admin", "10.0.0.5": "api", "203.0.113.10": "rasm"}  # 80-port


# ------------------------------------------------- Ichki soxta servislar (portsiz)

ichki = Flask("zaiflab_ichki", static_folder=None, template_folder=None)
MATN = {"Content-Type": "text/plain; charset=utf-8"}


@ichki.route("/api/ichki/")
def ichki_api():
    return "BozorUz ichki API\nAdmin panel: http://localhost/ichki/admin\n", MATN


@ichki.route("/admin/ichki/admin")
def ichki_admin():
    return f"BozorUz admin paneli (faqat localhost)\nMaxfiy kalit: {request.environ['lab.flag']}\n", MATN


@ichki.route("/admin/")
def ichki_bosh():
    return "Ichki server. Sahifalar: /ichki/admin\n", MATN


@ichki.route("/rasm/<any('telefon.png', 'noutbuk.png'):nom>")
def ichki_rasm(nom):
    return b"\x89PNG\r\n\x1a\n" + nom.encode(), {"Content-Type": "image/png"}


# ---------------------------------------------------------- Soxta HTTP klient

def ip_ajrat(host):
    """IP manzilni inet_aton qoidalari bilan o'qiydi: 127.1, 0x7f000001, 2130706433, 0177.0.0.1."""
    try:
        v6 = ipaddress.ip_address(host)
        if v6.version == 6:
            if v6.ipv4_mapped:
                return v6.ipv4_mapped
            return ipaddress.IPv4Address("127.0.0.1") if v6.is_loopback else None
    except ValueError:
        pass
    qismlar = host.split(".")
    if not 1 <= len(qismlar) <= 4:
        return None
    sonlar = []
    for q in qismlar:
        if re.fullmatch(r"0x[0-9a-f]{1,16}", q):
            sonlar.append(int(q, 16))
        elif re.fullmatch(r"0[0-7]{0,20}", q):
            sonlar.append(int(q, 8))
        elif re.fullmatch(r"[1-9][0-9]{0,15}", q):
            sonlar.append(int(q))
        else:
            return None
    *bosh, oxir = sonlar
    if any(s > 255 for s in bosh) or oxir >= 256 ** (4 - len(bosh)):
        return None
    return ipaddress.IPv4Address(sum(s << (24 - 8 * n) for n, s in enumerate(bosh)) + oxir)


def ip_top(host):
    """Soxta DNS: nom yoki IP → IPv4Address (topilmasa None)."""
    host = host.rstrip(".")
    return ip_ajrat(DNS.get(host, host))


class Klient:
    """requests.get() o'rnida. Faqat SERVISLAR dagi soxta manzillarga "ulanadi"."""

    def __init__(self, flag):
        self._flag = flag

    def get(self, url):
        u = urlsplit(url)
        if u.scheme != "http" or not u.hostname:
            raise ValueError("Faqat http:// manzillar.")
        ip = ip_top(u.hostname)
        if ip is not None and ip == ipaddress.IPv4Address("0.0.0.0"):
            ip = ipaddress.IPv4Address("127.0.0.1")  # Linux'da 0.0.0.0 ga ulanish — localhost
        servis = SERVISLAR.get(str(ip)) if u.port in (None, 80) else None
        if servis is None:
            raise ValueError("Serverga ulanib bo'lmadi.")
        yol = u.path.removeprefix("/rasm") if servis == "rasm" else u.path
        resp = ichki.test_client().get(f"/{servis}{yol or '/'}", query_string="",
                                       environ_overrides={"lab.flag": self._flag})
        if resp.status_code != 200:
            raise ValueError(f"Server {resp.status_code} qaytardi.")
        return resp.mimetype, resp.data


# ---------------------------------------------------------------- Darajalar
# Har bir funksiya talabaga "Manba kodni ko'rish" tugmasi orqali ko'rsatiladi.

def daraja_oson(klient, url):
    # Foydalanuvchi bergan istalgan manzilga server nomidan so'rov yuboriladi
    return klient.get(url)


def daraja_orta(klient, url):
    # "Himoya": manzilda rasm serverimiz nomi bo'lishi shart
    if "rasm.bozoruz.test" not in url:
        raise ValueError("Faqat rasm.bozoruz.test dan yuklash mumkin!")
    return klient.get(url)


def daraja_qiyin(klient, url):
    # "Himoya": ichki manzillar qora ro'yxati
    host = (urlsplit(url).hostname or "").rstrip(".")
    if host in {"localhost", "127.0.0.1", "0.0.0.0", "::1", "ichki-api", "10.0.0.5"}:
        raise ValueError("Ichki manzillar taqiqlangan!")
    return klient.get(url)


def daraja_xavfsiz(klient, url):
    # To'g'ri yechim: 1) sxema, host va port aniq oq ro'yxatda; 2) nom qaysi IP ga
    # yechilishi tekshiriladi — ichki tarmoq bo'lsa, rad etiladi.
    u = urlsplit(url)
    if u.scheme != "http" or u.netloc != "rasm.bozoruz.test":
        raise ValueError("Faqat http://rasm.bozoruz.test dan yuklash mumkin.")
    ip = ip_top(u.hostname)
    if ip is None or any(ip in tarmoq for tarmoq in ICHKI_TARMOQLAR):
        raise ValueError("Ichki manzillar taqiqlangan.")
    return klient.get(url)


HANDLERS = {
    "oson": daraja_oson,
    "orta": daraja_orta,
    "qiyin": daraja_qiyin,
    "xavfsiz": daraja_xavfsiz,
}

HINTS = {
    "oson": [
        "So'rovni sizning brauzeringiz emas, BozorUz serveri yuboradi. U qaysi manzillarni ko'ra oladi?",
        "Ichki API haqida eshitganmisiz? http://ichki-api/ichki/",
        "Admin panel faqat serverning o'zidan ochiladi: http://localhost/ichki/admin",
    ],
    "orta": [
        "Manba kodga qarang: nom manzilning qaysi qismida bo'lishi kerakligi tekshirilyaptimi?",
        "URL tuzilishi: http://foydalanuvchi@host/yo'l?so'rov#qism. Nomni host'dan boshqa joyga qo'ying.",
        "http://localhost/ichki/admin?rasm.bozoruz.test yoki http://rasm.bozoruz.test@localhost/ichki/admin",
    ],
    "qiyin": [
        "Qora ro'yxat matnni solishtiradi. Bitta IP manzilni necha xil yozish mumkin?",
        "IP — aslida 32 bitli son. 127.0.0.1 ni o'n oltilik yoki o'nlik songa aylantiring.",
        "0x7f000001, 2130706433 yoki qisqa yozuv 127.1 — hammasi bitta manzil.",
    ],
    "xavfsiz": [
        "Bu darajada hujum ishlamaydi. Oldingi payload'larni sinab ko'ring.",
        "netloc butunlay solishtiriladi: foydalanuvchi@, port yoki subdomen qo'shib bo'lmaydi.",
        "Ikkinchi qatlam: nom yechilgan IP tekshiriladi, shuning uchun IP'ning turli yozuvlari ham yordam bermaydi.",
    ],
}


@bp.route("/", methods=["GET", "POST"])
@core.login_required
def index():
    level = core.current_level()
    handler = HANDLERS[level]
    flag = core.make_flag(session["user_id"], MODULE, level) if level in core.SOLVABLE_LEVELS else "—"

    matn, rasm, error = None, None, None
    url = request.form.get("url", "").strip()[:MAX_URL]
    if request.method == "POST":
        try:
            tur, baytlar = handler(Klient(flag), url)
            if tur.startswith("image/"):
                rasm = len(baytlar)
            else:
                matn = baytlar.decode("utf-8", "replace")
        except ValueError as exc:  # urlsplit xatolari ham shu yerda
            error = str(exc)

    return render_template(
        "ssrf.html",
        module=MODULE,
        url=url,
        max_url=MAX_URL,
        rasm_host=RASM_HOST,
        matn=matn,
        rasm=rasm,
        error=error,
        hints=HINTS[level],
        source=inspect.getsource(handler),
        solved=core.solved_levels(session["user_id"], MODULE),
    )
