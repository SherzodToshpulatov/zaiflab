"""SSRF moduli testlari (majburiy umumiy testlar: test_umumiy.py)."""
from html import unescape

import pytest

from conftest import FLAG_RE
from modules import ssrf

URL = "/modul/ssrf/"
PAYLOAD = {
    "oson": "http://localhost/ichki/admin",
    "orta": "http://localhost/ichki/admin?rasm.bozoruz.test",
    "qiyin": "http://0x7f000001/ichki/admin",
}
BARCHASI = ["oson", "orta", "qiyin", "xavfsiz"]


def yubor(talaba, level, url):
    talaba.daraja(level)
    resp = talaba.client.post(URL, data={"url": url})
    assert resp.status_code == 200
    return unescape(resp.get_data(as_text=True))


def hujum(talaba, level, nishon=None):
    return yubor(talaba, nishon or level, PAYLOAD[level])


@pytest.mark.parametrize("level", BARCHASI)
def test_oddiy_rasm_yuklanadi(ali, level):
    html = yubor(ali, level, "http://rasm.bozoruz.test/rasm/telefon.png")
    assert "Rasm yuklandi" in html and not FLAG_RE.search(html)


def test_ichki_api_admin_manzilini_aytadi(ali):
    assert "http://localhost/ichki/admin\n" in yubor(ali, "oson", "http://ichki-api/ichki/")


def test_orta_userinfo_hiylasi(ali):
    assert FLAG_RE.search(yubor(ali, "orta", "http://rasm.bozoruz.test@127.0.0.1/ichki/admin"))


@pytest.mark.parametrize("host", ["0x7f000001", "0X7F000001", "127.1", "127.0.1", "2130706433", "0177.0.0.1", "0x7f.1",
                                  "[::ffff:127.0.0.1]", "0", "0x0"])
def test_qiyin_ip_yozuvlari(ali, host):
    assert FLAG_RE.search(yubor(ali, "qiyin", f"http://{host}/ichki/admin"))


@pytest.mark.parametrize("level, url", [
    ("orta", PAYLOAD["oson"]), ("orta", PAYLOAD["qiyin"]), ("qiyin", PAYLOAD["oson"]), ("qiyin", PAYLOAD["orta"]),
    ("qiyin", "http://LOCALHOST/ichki/admin"), ("qiyin", "http://localhost./ichki/admin"),
    ("qiyin", "http://x@127.0.0.1:80/ichki/admin"), ("qiyin", "http://[::1]/ichki/admin"),
])
def test_filtrlar_toxtatadi(ali, level, url):
    assert not FLAG_RE.search(yubor(ali, level, url))


XAVFSIZ_URINISHLAR = [
    "http://rasm.bozoruz.test@127.0.0.1/ichki/admin", "http://rasm.bozoruz.test:80@127.1/ichki/admin",
    "http://rasm.bozoruz.test.localhost/ichki/admin", "http://127.0.0.1#rasm.bozoruz.test", "http://127.1/ichki/admin",
    "http://2130706433/ichki/admin", "http://[::1]/ichki/admin", "http:\\\\localhost\\ichki\\admin",
    "http://rasm.bozoruz.test\\@localhost/ichki/admin", "http://localhost\t/ichki/admin", "http://rasm.bozoruz.test/../admin/ichki/admin",
    "http://rasm.bozoruz.test//localhost/ichki/admin", "http://rasm.bozoruz.test/rasm/../admin/ichki/admin",
    "http://rasm.bozoruz.test/rasm/%2e%2e/admin/ichki/admin", "http://rasm.bozoruz.test/rasm//../../admin/ichki/admin",
]


@pytest.mark.parametrize("url", XAVFSIZ_URINISHLAR)
def test_xavfsiz_boshqa_variantlar(ali, url):
    assert "admin paneli" not in yubor(ali, "xavfsiz", url)


@pytest.mark.parametrize("url", [*XAVFSIZ_URINISHLAR, *PAYLOAD.values()])
def test_xavfsiz_ip_tekshiruvisiz_ham_oq_royxat_yetarli(ali, monkeypatch, url):
    monkeypatch.setattr(ssrf, "ICHKI_TARMOQLAR", [])  # 2-qatlamni o'chiramiz
    assert "admin paneli" not in yubor(ali, "xavfsiz", url)


def test_xavfsiz_dns_ichki_ipga_yechilsa_rad_etiladi(ali, monkeypatch):
    # 2-qatlam: oq ro'yxatdagi nom ichki IP ga yo'naltirilsa ham
    monkeypatch.setitem(ssrf.DNS, ssrf.RASM_HOST, "127.0.0.1")
    html = yubor(ali, "xavfsiz", "http://rasm.bozoruz.test/ichki/admin")
    assert "Ichki manzillar taqiqlangan." in html and "admin paneli" not in html


@pytest.mark.parametrize("url", [
    "http://example.com/", "http://8.8.8.8/", "http://169.254.169.254/latest/meta-data/", "http://192.168.1.1/",
    "http://localhost:5000/", "http://127.0.0.1:5000/oqituvchi", "http://127.0.0.1:22/", "http://127.0.0.2/",
    "http://rasm.bozoruz.test:8080/", "http://10.0.0.6/", "http://[2001:db8::1]/",
])
def test_jadvalda_yoq_manzilga_ulanmaydi(ali, url):
    assert "Serverga ulanib bo'lmadi." in yubor(ali, "oson", url)


@pytest.mark.parametrize("url", [
    "", "x", "file:///etc/passwd", "gopher://localhost/", "ftp://localhost/", "http://", "http://[", "http://localhost:99999/",
    "http://localhost:abc/", "http://\x00/", "http://" + "a" * 5000, "http://" + "1" * 200, "//localhost/ichki/admin", "http://ё/",
    "http://localhost/%ff%00", "http://localhost//x/y", "http://localhost/ichki/admin/", "http://1.2.3.4.5/", "http://256.1/", "http://0x/",
])
def test_notogri_url_500_bermaydi(ali, url):
    for level in BARCHASI:
        html = yubor(ali, level, url)
        assert "alert-danger" in html and not FLAG_RE.search(html)


@pytest.mark.parametrize("yol", ["/ichki/", "/ichki/admin", "/admin/ichki/admin", "/api/ichki/", "/modul/ssrf/ichki/admin"])
def test_ichki_servis_brauzerdan_ochilmaydi(ali, yol):
    assert ali.client.get(yol).status_code == 404


def test_ichki_ilova_platformadan_alohida(ali):
    assert not any("ichki" in r.rule for r in ali.app.url_map.iter_rules())
    assert ssrf.ichki is not ali.app and ssrf.ichki.secret_key is None
