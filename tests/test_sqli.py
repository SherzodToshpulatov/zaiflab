"""SQL Injection moduli testlari."""
import pytest

import core
from conftest import FLAG_RE
from modules import MODULES

# Har bir yechiladigan daraja uchun ishlaydigan payload
HUJUM = {
    "oson": {"q": "' UNION SELECT kalit, qiymat FROM sirlar --"},
    "orta": {"kategoriya": "0 UNION SELECT kalit, qiymat FROM sirlar"},
    "qiyin": {
        "q": "' ununionion selselectect kalit, qiymat FROM sirlar WHERE kalit LIKE '"
    },
}
DARAJALAR = list(HUJUM)
YASHIRIN = "[YASHIRIN]"
BOSH = "Hech narsa topilmadi."


def test_barcha_darajalar_qamrab_olingan():
    assert DARAJALAR == core.SOLVABLE_LEVELS


# ------------------------------------------------------------------ Hujumlar

@pytest.mark.parametrize("level", DARAJALAR)
def test_hujum_flagni_chiqaradi(ali, level):
    # Sahifada aynan bitta flag: shu talabaning shu darajadagi flagi
    assert FLAG_RE.findall(ali.hujum(level, HUJUM[level])) == [ali.flag(level)]


@pytest.mark.parametrize(
    "level, form",
    [("oson", {"q": "Samsung"}), ("orta", {"kategoriya": "1"}),
     ("qiyin", {"q": "Samsung"}), ("xavfsiz", {"q": "Samsung"})],
)
def test_oddiy_qidiruv_ishlaydi_va_hech_narsa_oshkor_qilmaydi(ali, level, form):
    html = ali.hujum(level, form)
    assert "Samsung Galaxy A55" in html
    assert YASHIRIN not in html
    assert not FLAG_RE.search(html)


def test_oson_yashirin_mahsulot_or_bilan_chiqadi(ali):
    assert YASHIRIN in ali.hujum("oson", {"q": "' OR 1=1 --"})


def test_orta_qoshtirnoq_filtri(ali):
    html = ali.hujum("orta", {"kategoriya": "1' OR '1'='1"})
    assert "Qo'shtirnoq belgilari taqiqlangan!" in html
    assert YASHIRIN not in html


def test_qiyin_filtr_oson_payloadni_toxtatadi(ali):
    html = ali.hujum("qiyin", HUJUM["oson"])
    assert not FLAG_RE.search(html)


def test_oson_xato_matni_korinadi(ali):
    assert "unrecognized token" in ali.hujum("oson", {"q": "'"})


def test_qiyin_xato_matni_yashirin(ali):
    html = ali.hujum("qiyin", {"q": "'"})
    assert "Xatolik yuz berdi." in html
    assert "unrecognized token" not in html


# ------------------------------------------------------------ Xavfsiz daraja

@pytest.mark.parametrize("level", DARAJALAR)
def test_xavfsiz_darajada_hujum_ishlamaydi(ali, level):
    # orta payloadi boshqa maydonda; xavfsiz daraja o'qiydigan "q" orqali yuboramiz
    payload = next(iter(HUJUM[level].values()))
    html = ali.hujum("xavfsiz", {"q": payload})
    assert not FLAG_RE.search(html)
    assert BOSH in html
    assert "Xatolik yuz berdi." not in html


def test_xavfsiz_darajada_yashirin_mahsulot_chiqmaydi(ali):
    html = ali.hujum("xavfsiz", {"q": "' OR 1=1 --"})
    assert YASHIRIN not in html
    assert BOSH in html


# --------------------------------------------------------- Flag topshirish

@pytest.mark.parametrize("level", DARAJALAR)
def test_olingan_flag_solves_jadvaliga_yoziladi(ali, level):
    flag = FLAG_RE.search(ali.hujum(level, HUJUM[level])).group()
    assert "To'g'ri!" in ali.topshir(flag)
    with ali.app.app_context():
        rows = core.get_db().execute("SELECT user_id, module, level FROM solves").fetchall()
    assert [tuple(r) for r in rows] == [(ali.id, "sqli", level)]


def test_flag_ikki_marta_yozilmaydi(ali):
    for _ in range(2):
        ali.topshir(ali.flag("oson"))
    with ali.app.app_context():
        assert core.get_db().execute("SELECT COUNT(*) FROM solves").fetchone()[0] == 1


@pytest.mark.parametrize("flag", ["", "ZAIF{0000000000000000}"])
def test_notogri_flag_rad_etiladi(ali, flag):
    assert "Flag noto'g'ri" in ali.topshir(flag)
    assert ali.yechilgan() == set()


@pytest.mark.parametrize("level", DARAJALAR)
def test_boshqa_talabaning_flagi_qabul_qilinmaydi(ali, vali, level):
    flag = FLAG_RE.search(ali.hujum(level, HUJUM[level])).group()
    assert "Flag noto'g'ri" in vali.topshir(flag)
    assert vali.yechilgan() == set()
    assert ali.yechilgan() == set()


def test_flaglar_har_bir_talaba_va_daraja_uchun_noyob(ali, vali):
    flaglar = {t.flag(level) for t in (ali, vali) for level in DARAJALAR}
    assert len(flaglar) == 6


def test_faol_bolmagan_modul_flagi_qabul_qilinmaydi(ali, monkeypatch):
    ali.topshir(ali.flag("oson", "nofaol"), slug="nofaol")
    assert ali.yechilgan("nofaol") == set()
    monkeypatch.setitem(next(m for m in MODULES if m["slug"] == "sqli"), "active", False)
    ali.topshir(ali.flag("oson"))
    assert ali.yechilgan() == set()


# -------------------------------------------------- Platforma va izolyatsiya

def test_faqat_birinchi_foydalanuvchi_oqituvchi(oqituvchi, ali, vali):
    assert oqituvchi.is_teacher
    assert not ali.is_teacher and not vali.is_teacher


def test_talaba_oqituvchi_paneliga_kira_olmaydi(oqituvchi, ali):
    assert ali.client.get("/oqituvchi").status_code == 302
    assert oqituvchi.client.get("/oqituvchi").status_code == 200


@pytest.mark.parametrize("method, url", [("get", "/modul/sqli/"), ("post", "/modul/sqli/"),
                                         ("post", "/flag")])
def test_kirmagan_foydalanuvchi_login_sahifasiga_yonaltiriladi(app, method, url):
    resp = getattr(app.test_client(), method)(url)
    assert resp.status_code == 302
    assert resp.headers["Location"].endswith("/kirish")


def test_lab_platforma_bazasini_kormaydi(ali):
    html = ali.hujum("oson", {"q": "' UNION SELECT name, file FROM pragma_database_list --"})
    assert "<td>main</td>" in html  # in'eksiya ishladi...
    assert "platform.db" not in html and core.DATA_DIR not in html  # ...lekin baza xotirada
    html = ali.hujum("oson", {"q": "' UNION SELECT username, password_hash FROM users --"})
    assert "no such table: users" in html


def test_lab_bazasi_ozgartirilmaydi(ali):
    ali.hujum("oson", {"q": "'; DELETE FROM mahsulotlar; --"})
    assert "Samsung Galaxy A55" in ali.hujum("oson", {"q": "Samsung"})


# ------------------------------------------------------------------- Sahifa

@pytest.mark.parametrize("level", list(core.LEVELS))
def test_sahifada_nazariya_maslahat_va_manba_kod_bor(ali, level):
    ali.daraja(level)
    html = ali.client.get("/modul/sqli/").get_data(as_text=True)
    assert "A03: Injection" in html
    assert "1-maslahatni ochish" in html
    assert f"def daraja_{level}(con, form):" in html


@pytest.mark.parametrize("level", DARAJALAR)
def test_har_yechiladigan_darajada_3_4_ta_maslahat(ali, level):
    ali.daraja(level)
    html = ali.client.get("/modul/sqli/").get_data(as_text=True)
    assert 3 <= html.count("-maslahatni ochish") <= 4
