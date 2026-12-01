"""CSRF moduli testlari."""
import re
from html import unescape
from pathlib import Path

import pytest

import core
from conftest import FLAG_RE
from modules import csrf

URL = "/modul/csrf/"
DARAJALAR = core.SOLVABLE_LEVELS
IMG = f'<img src="{csrf.MANZIL}?kimga={csrf.SIZ}&amp;summa=1000">'
AVTO = "<script>document.forms[0].submit()</script>"


def forma(token="", oxiri=AVTO, action=csrf.MANZIL):
    return (f'<form method="post" action="{action}"><input type="hidden" name="kimga" value="{csrf.SIZ}">'
            f'<input name="summa" value="1000"><input name="csrf_token" value="{token}"></form>{oxiri}')


def oz_tokeni(talaba, level="qiyin"):
    """Talaba o'z o'tkazma formasidan o'qiy oladigan token."""
    talaba.daraja(level)
    m = re.search(r'name="csrf_token" value="(\w+)"', talaba.client.get(URL).get_data(as_text=True))
    return m and m.group(1)


def hujum_html(talaba, level):
    """(host, html)"""
    if level == "oson":
        return "yovuz.test", IMG
    if level == "orta":
        return "tezpay.test.yovuz.test", forma()
    return "yovuz.test", forma(oz_tokeni(talaba))


def yubor(talaba, html, host="yovuz.test", yol="/", level=None):
    if level:
        talaba.daraja(level)
    resp = talaba.client.post(URL, data={"amal": "hujum", "host": host, "yol": yol, "html": html})
    assert resp.status_code == 200
    return unescape(resp.get_data(as_text=True))


def hujum(talaba, level):
    host, html = hujum_html(talaba, level)
    return yubor(talaba, html, host, level=level)


def muvaffaqiyat(html):
    return "puli sizga o'tdi" in html


# ------------------------------------------------------------------ Hujumlar

@pytest.mark.parametrize("level", DARAJALAR)
def test_hujum_flagni_chiqaradi(ali, level):
    html = hujum(ali, level)
    assert FLAG_RE.findall(html) == [ali.flag(level, "csrf")] and muvaffaqiyat(html)


@pytest.mark.parametrize("level", list(core.LEVELS))
def test_oddiy_otkazma_ishlaydi_lekin_flag_bermaydi(ali, level):
    token = oz_tokeni(ali, level) or ""
    resp = ali.client.post(URL, data={"amal": "otkaz", "kimga": csrf.QURBON, "summa": "5000", "csrf_token": token})
    html = unescape(resp.get_data(as_text=True))
    assert "5000 so'm o'tkazildi" in html and "Balans: 120000" in html
    assert not FLAG_RE.search(html)


@pytest.mark.parametrize("level", DARAJALAR)
@pytest.mark.parametrize("html", ["", "salom", "<img src=x>", f"<a href='{csrf.MANZIL}'>x</a>",
                                  forma(oxiri=""), forma(action="http://boshqa.test/otkazma")])
def test_sorovsiz_sahifa_flag_bermaydi(ali, level, html):
    html = yubor(ali, html, "tezpay.test.yovuz.test", level=level)
    assert "hech qanday so'rov ketmadi" in html and not FLAG_RE.search(html)


def test_orta_get_va_oddiy_domen_rad_etiladi(ali):
    assert not muvaffaqiyat(yubor(ali, IMG, "tezpay.test.yovuz.test", level="orta"))
    assert not muvaffaqiyat(yubor(ali, forma(), "yovuz.test"))


def test_orta_yol_orqali_faqat_unsafe_url_bilan(ali):
    # Standart siyosatda brauzer boshqa saytga faqat origin yuboradi
    assert not muvaffaqiyat(yubor(ali, forma(), yol="/tezpay.test", level="orta"))
    meta = '<meta name="referrer" content="unsafe-url">'
    assert muvaffaqiyat(yubor(ali, meta + forma(), yol="/tezpay.test"))


def test_qiyin_tokensiz_va_soxta_token_rad_etiladi(ali):
    for token in ("", "0" * 32, "ё"):
        assert not muvaffaqiyat(yubor(ali, forma(token), level="qiyin"))


@pytest.mark.parametrize("level", ["oson", "orta"])
def test_token_faqat_qiyin_va_xavfsizda(ali, level):
    assert oz_tokeni(ali, level) is None


@pytest.mark.parametrize("oxiri", [
    AVTO,
    "<script>document.querySelector('form').requestSubmit()</script>",
    "<svg onload='document.forms[0].submit()'>",
])
def test_bot_avto_submitni_taniydi(ali, oxiri):
    assert muvaffaqiyat(yubor(ali, forma(oxiri=oxiri), level="oson"))


def test_bot_tugmali_formani_bosadi(ali):
    html = forma(oxiri="").replace("</form>", "<button>Sovg'ani olish</button></form>")
    assert muvaffaqiyat(yubor(ali, html, level="oson"))


# ------------------------------------------------------------ Xavfsiz daraja

@pytest.mark.parametrize("level", DARAJALAR)
def test_xavfsiz_darajada_hujum_ishlamaydi(ali, level):
    host, html = hujum_html(ali, level)
    javob = yubor(ali, html, host, level="xavfsiz")
    assert not FLAG_RE.search(javob) and not muvaffaqiyat(javob)


@pytest.mark.parametrize("level", DARAJALAR)
def test_xavfsiz_samesite_siz_ham_token_yetarli(ali, level, monkeypatch):
    monkeypatch.setitem(csrf.SAMESITE, "xavfsiz", "None")  # 2-qatlamni o'chiramiz
    host, html = hujum_html(ali, level)
    html = yubor(ali, html, host, level="xavfsiz")
    assert "CSRF token noto'g'ri." in html or "Faqat POST" in html
    assert "8600-0001 → 8600-0007" not in html


def test_xavfsiz_tokensiz_ham_samesite_yetarli(ali, monkeypatch):
    monkeypatch.setitem(csrf.HANDLERS, "xavfsiz", csrf.daraja_oson)  # 1-qatlamni o'chiramiz
    html = yubor(ali, IMG, level="xavfsiz")
    assert "sessiya cookie'si yo'q" in html and "8600-0001 → 8600-0007" not in html


def test_qurbon_tokeni_talabaga_korinmaydi(ali):
    with ali.app.app_context():
        sirlar = {csrf.csrf_token(ali.id, csrf.QURBON), csrf.sessiya_id(ali.id, csrf.QURBON)}
    for level in core.LEVELS:
        html = hujum(ali, level) if level in DARAJALAR else yubor(ali, IMG, level=level)
        assert not any(s in html for s in sirlar)


def test_talabalar_tokeni_har_xil(ali, vali):
    assert oz_tokeni(ali) != oz_tokeni(vali)
    assert not muvaffaqiyat(yubor(vali, forma(oz_tokeni(ali)), level="qiyin"))


# -------------------------------------------------------------- Izolyatsiya

@pytest.mark.parametrize("host", ["tezpay.test", "x.tezpay.test", "yovuz.test.tezpay.test", "example.com",
                                  "yovuz.test@tezpay.test", "xyovuz.test", "yovuz.test/", "yovuz.test:80",
                                  ".yovuz.test", "a" * 200 + ".yovuz.test"])
def test_begona_domen_tanlab_bolmaydi(host):
    with pytest.raises(ValueError):
        csrf.sahifa_manzili(host, "/")


def test_hujum_sahifasi_render_qilinmaydi(ali):
    resp = ali.client.post(URL, data={"amal": "hujum", "html": "</textarea><script>alert(1)</script>",
                                      "host": '"><script>alert(2)</script>'})
    xom = resp.get_data(as_text=True)
    assert "<script>alert" not in xom and "</textarea><script" not in xom


@pytest.mark.parametrize("html", ["<![", "<!doctype [", '<img src="http://[">', "<form" * 500, "\x00", "<" * 4000])
def test_buzuq_html_500_bermaydi(ali, html):
    yubor(ali, html, level="oson")


def test_buzuq_manzil_500_bermaydi(ali):
    for yol in ("[", "//[", "\x00", "ё" * 300):
        yubor(ali, forma(), yol=yol, level="oson")


def test_sorovlar_soni_cheklangan():
    assert len(csrf.sorovlar(IMG * 50, "http://yovuz.test/")) == csrf.MAX_SOROV


@pytest.mark.parametrize("summa", ["-1000", "0", "1e3", "９００", "abc", "", "99999999", "9" * 3000])
def test_notogri_summa(ali, summa):
    html = yubor(ali, f'<img src="{csrf.MANZIL}?kimga={csrf.SIZ}&summa={summa}">', level="oson")
    assert not muvaffaqiyat(html)


def test_platform_db_ga_va_diskka_yozmaydi(ali):
    for level in DARAJALAR:
        hujum_html(ali, level)
    oldin, fayllar = Path(core.DB_PATH).read_bytes(), set(Path(core.DATA_DIR).rglob("*"))
    for level in DARAJALAR:
        hujum(ali, level)
    assert Path(core.DB_PATH).read_bytes() == oldin
    assert set(Path(core.DATA_DIR).rglob("*")) == fayllar


# --------------------------------------------------------- Flag topshirish

@pytest.mark.parametrize("level", DARAJALAR)
def test_olingan_flag_solves_jadvaliga_yoziladi(ali, level):
    assert "To'g'ri!" in ali.topshir(FLAG_RE.search(hujum(ali, level)).group(), "csrf")
    with ali.app.app_context():
        rows = core.get_db().execute("SELECT user_id, module, level FROM solves").fetchall()
    assert [tuple(r) for r in rows] == [(ali.id, "csrf", level)]


@pytest.mark.parametrize("level", DARAJALAR)
def test_boshqa_talabaning_flagi_qabul_qilinmaydi(ali, vali, level):
    flag = FLAG_RE.search(hujum(ali, level)).group()
    assert "Flag noto'g'ri" in vali.topshir(flag, "csrf")
    assert vali.yechilgan("csrf") == ali.yechilgan("csrf") == set()


# ------------------------------------------------------------------- Sahifa

@pytest.mark.parametrize("level", list(core.LEVELS))
def test_sahifada_nazariya_maslahat_va_manba_kod_bor(ali, level):
    ali.daraja(level)
    html = ali.client.get(URL).get_data(as_text=True)
    assert "A01: Broken Access Control" in html
    assert 3 <= html.count("-maslahatni ochish") <= 4
    assert f"def daraja_{level}(con, sorov):" in html


def test_kirmagan_foydalanuvchi_login_sahifasiga_yonaltiriladi(app):
    for resp in (app.test_client().get(URL), app.test_client().post(URL)):
        assert resp.status_code == 302 and resp.headers["Location"].endswith("/kirish")
