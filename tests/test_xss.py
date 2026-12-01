"""XSS moduli testlari."""
from concurrent.futures import ThreadPoolExecutor
from html import unescape
from html.parser import HTMLParser
from pathlib import Path

import pytest

import core
from conftest import FLAG_RE, PAROL
from modules import xss
from modules.xss import MAX_SHARH, bajariladigan_kodlar

URL = "/modul/xss/"
SCRIPT = "<script>alert(window.ADMIN_FLAG)</script>"
IMG = '<img src=x onerror="alert(window.ADMIN_FLAG)">'
ATRIBUT = '" autofocus onfocus="alert(window.ADMIN_FLAG)'

# (daraja, vektor, payload)
HUJUM = [
    ("oson", "q", SCRIPT),
    ("oson", "sharh", SCRIPT),
    ("orta", "q", IMG),
    ("orta", "sharh", IMG),
    ("qiyin", "q", ATRIBUT),
]
DARAJALAR = core.SOLVABLE_LEVELS
hujumlar = pytest.mark.parametrize("level, vektor, payload", HUJUM)


class _Iframe(HTMLParser):
    attrs = None

    def handle_starttag(self, tag, attrs):
        if tag == "iframe":
            assert self.attrs is None, "Sahifada bitta iframe bo'lishi kerak"
            self.attrs = dict(attrs)


def iframe(resp):
    assert resp.status_code == 200
    parser = _Iframe()
    parser.feed(resp.get_data(as_text=True))
    return parser.attrs


def sahna(resp):
    return iframe(resp)["srcdoc"]


def yubor(talaba, amal, **form):
    return talaba.client.post(URL, data={"amal": amal, **form})


def hujum(talaba, level, vektor, payload):
    """Payloadni joylab, admin botni chaqiradi."""
    talaba.daraja(level)
    if vektor == "sharh":
        yubor(talaba, "sharh", sharh=payload)
        return yubor(talaba, "bot")
    return yubor(talaba, "bot", q=payload)


def sharhlar(talaba):
    return xss.sharhlar_ol(talaba.id)


# ------------------------------------------------------------------ Hujumlar

def test_barcha_darajalar_qamrab_olingan():
    assert {h[0] for h in HUJUM} == set(DARAJALAR)


@hujumlar
def test_hujum_flagni_chiqaradi(ali, level, vektor, payload):
    resp = hujum(ali, level, vektor, payload)
    assert FLAG_RE.findall(resp.get_data(as_text=True)) == [ali.flag(level, "xss")]
    assert "window.ADMIN_FLAG = " in sahna(resp)
    assert payload in sahna(resp)


@hujumlar
def test_botsiz_flag_sahifada_yoq(ali, level, vektor, payload):
    ali.daraja(level)
    for resp in (yubor(ali, "qidiruv", q=payload), yubor(ali, "sharh", sharh=payload),
                 ali.client.get(URL)):
        assert not FLAG_RE.search(resp.get_data(as_text=True))


@pytest.mark.parametrize("level", DARAJALAR)
@pytest.mark.parametrize("q", ["", "Samsung", "window.ADMIN_FLAG", "<b>ADMIN_FLAG</b>"])
def test_xss_siz_bot_flag_bermaydi(ali, level, q):
    ali.daraja(level)
    resp = yubor(ali, "bot", q=q)
    assert not FLAG_RE.search(resp.get_data(as_text=True))
    assert "Hech qanday skript bajarilmadi" in resp.get_data(as_text=True)


def test_flagni_oqimaydigan_skript_flag_bermaydi(ali):
    resp = hujum(ali, "oson", "q", "<script>alert(1)</script>")
    assert not FLAG_RE.search(resp.get_data(as_text=True))
    assert "ochiq murojaat topilmadi" in resp.get_data(as_text=True)


@pytest.mark.parametrize("kod", ["alert(window[atob('QURNSU5fRkxBRw==')])", "eval('alert(window.ADM'+'IN_FLAG)')"])
def test_yashirilgan_kod_hisobga_olinmaydi(ali, kod):
    resp = hujum(ali, "oson", "q", f"<script>{kod}</script>")
    assert not FLAG_RE.search(resp.get_data(as_text=True))
    assert "ochiq murojaat topilmadi" in resp.get_data(as_text=True)


@pytest.mark.parametrize("level", DARAJALAR)
def test_bot_qoidasi_topshiriq_va_maslahatlarda_bor(ali, level):
    ali.daraja(level)
    assert unescape(ali.client.get(URL).get_data(as_text=True)).count(xss.BOT_QOIDASI) == 2


def test_bot_sandboxda_bloklangan_hodisalarni_ozi_yuboradi(ali):
    # Chrome sandbox iframe ichida autofocus'ni bloklaydi
    html = sahna(hujum(ali, "qiyin", "q", ATRIBUT))
    assert 'hasAttribute("autofocus")' in html and 'yubor(el, "focus")' in html


def test_orta_script_tegini_olib_tashlaydi(ali):
    for vektor in ("q", "sharh"):
        resp = hujum(ali, "orta", vektor, SCRIPT)
        assert "<script" not in sahna(resp)
        assert not FLAG_RE.search(resp.get_data(as_text=True))


@pytest.mark.parametrize("vektor, payload", [("q", SCRIPT), ("q", IMG), ("sharh", SCRIPT),
                                             ("sharh", IMG), ("sharh", ATRIBUT)])
def test_qiyin_teglar_va_sharhlar_orqali_otib_bolmaydi(ali, vektor, payload):
    resp = hujum(ali, "qiyin", vektor, payload)
    assert not FLAG_RE.search(resp.get_data(as_text=True))


# ------------------------------------------------------------ Xavfsiz daraja

@hujumlar
def test_xavfsiz_darajada_hujum_ishlamaydi(ali, level, vektor, payload):
    resp = hujum(ali, "xavfsiz", vektor, payload)
    assert not FLAG_RE.search(resp.get_data(as_text=True))
    # CSP'dan mustaqil: autoescape'ning o'zi ham yetarli
    assert bajariladigan_kodlar(sahna(resp)) == []


def test_xavfsiz_csp_inline_skriptni_taqiqlaydi(ali):
    ali.daraja("xavfsiz")
    csp = ali.client.get(URL).headers["Content-Security-Policy"]
    qoidalar = dict(q.strip().split(" ", 1) for q in csp.split(";"))
    assert qoidalar["script-src"] == "'self'"
    assert qoidalar["object-src"] == qoidalar["base-uri"] == "'none'"


# -------------------------------------------------------------- Izolyatsiya

@pytest.mark.parametrize("level", list(core.LEVELS))
def test_iframe_sandbox_va_tashqi_sorov_taqiqi(ali, level):
    ali.daraja(level)
    resp = ali.client.get(URL)
    assert set(iframe(resp)["sandbox"].split()) == {"allow-scripts", "allow-modals"}
    csp = resp.headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp and "connect-src 'none'" in csp


@pytest.mark.parametrize("level", list(core.LEVELS))
@pytest.mark.parametrize("payload", [SCRIPT, IMG, ATRIBUT, '"></iframe>' + SCRIPT])
def test_payload_platforma_sahifasiga_chiqmaydi(ali, level, payload):
    ali.daraja(level)
    yubor(ali, "sharh", sharh=payload)
    for amal in ("qidiruv", "bot"):
        resp = yubor(ali, amal, q=payload)
        assert bajariladigan_kodlar(resp.get_data(as_text=True)) == []


@pytest.mark.parametrize("html", [
    "<img onerror=ADMIN_FLAG>",
    "<textarea><img src=x onerror=ADMIN_FLAG></textarea>",
    "<!-- <script>ADMIN_FLAG</script> -->",
    "<script>ADMIN_FLAG",
    "<script type=text/plain>ADMIN_FLAG</script>",
    "<input onfocus=ADMIN_FLAG>",
    "<b onnarsa=ADMIN_FLAG>",
    "&lt;script&gt;ADMIN_FLAG&lt;/script&gt;",
])
def test_bot_bajarilmaydigan_kodni_hisobga_olmaydi(html):
    assert bajariladigan_kodlar(html) == []


@pytest.mark.parametrize("html", [
    "<svg/onload=ADMIN_FLAG>",
    "<ScRiPt>ADMIN_FLAG</sCrIpT>",
    "<details open ontoggle=ADMIN_FLAG>",
    "<a href='java\tscript:ADMIN_FLAG'>x</a>",
    "<b onclick=ADMIN_FLAG>x</b>",
])
def test_bot_boshqa_vektorlarni_taniydi(html):
    assert any("ADMIN_FLAG" in kod for kod in bajariladigan_kodlar(html))


# ---------------------------------------------------------------- Sharhlar

def test_sharh_saqlanadi_va_tozalanadi(ali):
    yubor(ali, "sharh", sharh="zo'r telefon")
    assert "zo'r telefon" in sahna(ali.client.get(URL))
    yubor(ali, "tozalash")
    assert sharhlar(ali) == []


def test_sharhlar_har_bir_talabaga_alohida(ali, vali):
    yubor(ali, "sharh", sharh="alining sharhi")
    assert sharhlar(vali) == []
    assert "alining sharhi" not in vali.client.get(URL).get_data(as_text=True)


def test_bir_brauzerda_boshqa_talaba_kirsa_sharh_korinmaydi(ali, vali):
    yubor(ali, "sharh", sharh="alining sharhi")
    ali.client.post("/kirish", data={"username": "vali", "password": PAROL})
    assert "alining sharhi" not in ali.client.get(URL).get_data(as_text=True)


def test_sharhlar_10_tadan_oshmaydi(ali):
    for i in range(MAX_SHARH + 3):
        yubor(ali, "sharh", sharh=f"sharh-{i}")
    assert MAX_SHARH == 10
    assert sharhlar(ali) == [f"sharh-{i}" for i in range(3, 13)]


def test_bosh_sharh_saqlanmaydi(ali):
    yubor(ali, "sharh", sharh="   ")
    assert sharhlar(ali) == []


def test_eng_katta_sharhlar_toliq_saqlanadi_va_cookiega_tushmaydi(ali):
    matnlar = [chr(0x1F300 + i) * 150 for i in range(10)]
    for matn in matnlar:
        resp = yubor(ali, "sharh", sharh=matn + "ortiqcha")
    assert sharhlar(ali) == matnlar
    with ali.client.session_transaction() as s:
        assert "xss_sharhlar" not in s
    assert len(ali.client.get_cookie("session").value) < 1000
    assert resp.status_code == 200


def test_parallel_sharhlar_ham_10_tadan_oshmaydi(ali):
    with ThreadPoolExecutor(8) as p:
        list(p.map(lambda i: xss.sharh_qosh(ali.id, f"s{i}"), range(40)))
    assert len(sharhlar(ali)) == MAX_SHARH


def test_tozalash_va_chegara_boshqa_talabaga_tegmaydi(ali, vali):
    yubor(vali, "sharh", sharh="valiniki")
    for i in range(12):
        yubor(ali, "sharh", sharh=f"s{i}")
    yubor(ali, "tozalash")
    assert sharhlar(ali) == [] and sharhlar(vali) == ["valiniki"]


def test_sharhlar_alohida_bazada(ali):
    oldin = Path(core.DB_PATH).read_bytes()
    yubor(ali, "sharh", sharh="alohida-baza")
    assert b"alohida-baza" in (Path(core.DATA_DIR) / "lab_xss.db").read_bytes()
    assert Path(core.DB_PATH).read_bytes() == oldin


def test_sharhlar_chiqib_qayta_kirganda_saqlanadi(ali):
    yubor(ali, "sharh", sharh="qolsin")
    ali.client.post("/chiqish")
    ali.client.post("/kirish", data={"username": "ali", "password": PAROL})
    assert "qolsin" in sahna(ali.client.get(URL))


# --------------------------------------------------------- Flag topshirish

@hujumlar
def test_olingan_flag_solves_jadvaliga_yoziladi(ali, level, vektor, payload):
    flag = FLAG_RE.search(sahna(hujum(ali, level, vektor, payload))).group()
    assert "To'g'ri!" in ali.topshir(flag, "xss")
    with ali.app.app_context():
        rows = core.get_db().execute("SELECT user_id, module, level FROM solves").fetchall()
    assert [tuple(r) for r in rows] == [(ali.id, "xss", level)]


@hujumlar
def test_boshqa_talabaning_flagi_qabul_qilinmaydi(ali, vali, level, vektor, payload):
    flag = FLAG_RE.search(sahna(hujum(ali, level, vektor, payload))).group()
    assert "Flag noto'g'ri" in vali.topshir(flag, "xss")
    assert vali.yechilgan("xss") == ali.yechilgan("xss") == set()


def test_sqli_flagi_xss_uchun_qabul_qilinmaydi(ali):
    ali.topshir(ali.flag("oson", "sqli"), "xss")
    assert ali.yechilgan("xss") == set()


# ------------------------------------------------------------------- Sahifa

@pytest.mark.parametrize("level", list(core.LEVELS))
def test_sahifada_nazariya_maslahat_va_manba_kod_bor(ali, level):
    ali.daraja(level)
    html = ali.client.get(URL).get_data(as_text=True)
    assert "A03: Injection" in html
    assert 3 <= html.count("-maslahatni ochish") <= 4
    assert f"def daraja_{level}(sharhlar, form):" in html


def test_daraja_tanlash_csp_bilan_mos(ali):
    html = ali.client.get(URL).get_data(as_text=True)
    assert "onchange=" not in html and "daraja.js" in html


def test_kirmagan_foydalanuvchi_login_sahifasiga_yonaltiriladi(app):
    for resp in (app.test_client().get(URL), app.test_client().post(URL)):
        assert resp.status_code == 302 and resp.headers["Location"].endswith("/kirish")
