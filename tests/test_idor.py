"""IDOR moduli testlari."""
import base64
from html import unescape

import pytest

import core
from conftest import FLAG_RE
from modules.idor import FLAG_ID, SIZ, buyurtma_uuid

URL = "/modul/idor/"
DARAJALAR = core.SOLVABLE_LEVELS


def api(talaba, level):
    talaba.daraja(level)
    return talaba.client.get(URL + "api/buyurtmalar/oxirgi").get_json()


def och(talaba, level, kod):
    talaba.daraja(level)
    return talaba.client.get(f"{URL}buyurtma/{kod}")


def payload(talaba, level):
    """Talabaning o'zi topa oladigan ma'lumotdan begona buyurtma kodini yasaydi."""
    if level == "oson":
        return str(FLAG_ID)
    if level == "orta":
        return base64.urlsafe_b64encode(str(FLAG_ID).encode()).decode()
    return next(b["uuid"] for b in api(talaba, "qiyin") if b["mahsulot"] == "MacBook Air M3")


def hujum(talaba, level):
    kod = payload(talaba, level)
    return unescape(och(talaba, level, kod).get_data(as_text=True))


# ------------------------------------------------------------------ Hujumlar

@pytest.mark.parametrize("level", DARAJALAR)
def test_hujum_flagni_chiqaradi(ali, level):
    html = hujum(ali, level)
    assert FLAG_RE.findall(html) == [ali.flag(level, "idor")]
    assert "Jasur" in html


@pytest.mark.parametrize("level", list(core.LEVELS))
def test_royxatda_faqat_oz_buyurtmalari(ali, level):
    ali.daraja(level)
    html = ali.client.get(URL).get_data(as_text=True)
    assert "Redmi Note 13" in html and "MacBook" not in html
    assert not FLAG_RE.search(html)


@pytest.mark.parametrize("level", list(core.LEVELS))
def test_oz_buyurtmasi_sahifadagi_havola_orqali_ochiladi(ali, level):
    ali.daraja(level)
    html = ali.client.get(URL).get_data(as_text=True)
    havolalar = [q.split('"')[0] for q in html.split('href="')[1:] if "/buyurtma/" in q.split('"')[0]]
    assert len(havolalar) == 2
    resp = ali.client.get(havolalar[0])
    assert resp.status_code == 200 and "Ish vaqtida yetkazing" in resp.get_data(as_text=True)


@pytest.mark.parametrize("level, boshqa", [("orta", "oson"), ("qiyin", "oson"), ("qiyin", "orta")])
def test_oson_payload_yuqori_darajada_ishlamaydi(ali, level, boshqa):
    assert och(ali, level, payload(ali, boshqa)).status_code == 404


@pytest.mark.parametrize("level", ["oson", "orta", "xavfsiz"])
def test_api_faqat_qiyin_darajada_uuid_sizdiradi(ali, level):
    assert all(set(b) == {"mahsulot"} for b in api(ali, level))
    assert len([b for b in api(ali, "qiyin") if b["uuid"]]) == 5


@pytest.mark.parametrize("level", list(core.LEVELS))
@pytest.mark.parametrize("kod", ["abc", "99999", "-1", "9" * 40, "!!!", "1' OR '1'='1"])
def test_notogri_kod_404(ali, level, kod):
    assert och(ali, level, kod).status_code == 404


# ------------------------------------------------------------ Xavfsiz daraja

@pytest.mark.parametrize("level", DARAJALAR)
def test_xavfsiz_darajada_hujum_ishlamaydi(ali, level):
    resp = och(ali, "xavfsiz", payload(ali, level))
    html = resp.get_data(as_text=True)
    assert resp.status_code == 404
    assert not FLAG_RE.search(html) and "Jasur" not in html


def test_xavfsiz_begona_va_yoq_buyurtma_farqlanmaydi(ali):
    kod = payload(ali, "qiyin")
    ali.daraja("xavfsiz")
    ali.client.get(URL)  # "Daraja: ..." xabarini tozalash
    begona = ali.client.get(URL + "buyurtma/" + kod)
    yoq = ali.client.get(URL + "buyurtma/00000000-0000-4000-8000-000000000000")
    assert begona.status_code == yoq.status_code == 404
    assert begona.get_data() == yoq.get_data()


def test_uuid_har_bir_talabaga_alohida(ali, vali):
    with ali.app.app_context():
        assert buyurtma_uuid(ali.id, FLAG_ID) != buyurtma_uuid(vali.id, FLAG_ID)
    assert och(vali, "qiyin", payload(ali, "qiyin")).status_code == 404
    assert SIZ not in (ali.id, vali.id)  # lab mijozi platforma foydalanuvchisi emas


# --------------------------------------------------------- Flag topshirish

@pytest.mark.parametrize("level", DARAJALAR)
def test_olingan_flag_solves_jadvaliga_yoziladi(ali, level):
    assert "To'g'ri!" in ali.topshir(FLAG_RE.search(hujum(ali, level)).group(), "idor")
    with ali.app.app_context():
        rows = core.get_db().execute("SELECT user_id, module, level FROM solves").fetchall()
    assert [tuple(r) for r in rows] == [(ali.id, "idor", level)]


@pytest.mark.parametrize("level", DARAJALAR)
def test_boshqa_talabaning_flagi_qabul_qilinmaydi(ali, vali, level):
    flag = FLAG_RE.search(hujum(ali, level)).group()
    assert "Flag noto'g'ri" in vali.topshir(flag, "idor")
    assert vali.yechilgan("idor") == ali.yechilgan("idor") == set()


# ------------------------------------------------------------------- Sahifa

@pytest.mark.parametrize("level", list(core.LEVELS))
def test_sahifada_nazariya_maslahat_va_manba_kod_bor(ali, level):
    ali.daraja(level)
    html = ali.client.get(URL).get_data(as_text=True)
    assert "A01: Broken Access Control" in html
    assert 3 <= html.count("-maslahatni ochish") <= 4
    assert f"def daraja_{level}(con, mijoz_id, kod):" in html


@pytest.mark.parametrize("yol", ["", "buyurtma/1042", "api/buyurtmalar/oxirgi"])
def test_kirmagan_foydalanuvchi_login_sahifasiga_yonaltiriladi(app, yol):
    resp = app.test_client().get(URL + yol)
    assert resp.status_code == 302 and resp.headers["Location"].endswith("/kirish")
