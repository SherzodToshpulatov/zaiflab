"""Path Traversal moduli testlari (majburiy umumiy testlar: test_umumiy.py)."""
from html import unescape

import pytest

from conftest import FLAG_RE
from modules import path

URL = "/modul/path/"
PAYLOAD = {
    "oson": "../maxfiy/flag.txt",
    "orta": "....//maxfiy/flag.txt",
    "qiyin": "%2e%2e%2fmaxfiy%2fflag.txt",
}
BARCHASI = ["oson", "orta", "qiyin", "xavfsiz"]


def och(talaba, level, fayl):
    talaba.daraja(level)
    resp = talaba.client.get(URL, query_string={"fayl": fayl})
    assert resp.status_code == 200
    return unescape(resp.get_data(as_text=True))


def hujum(talaba, level, nishon=None):
    return och(talaba, nishon or level, PAYLOAD[level])


@pytest.mark.parametrize("level", BARCHASI)
def test_oddiy_hujjat_ochiladi(ali, level):
    html = och(ali, level, "dars-jadvali.txt")
    assert "Dushanba: Kriptografiya" in html and not FLAG_RE.search(html)


@pytest.mark.parametrize("level, fayl", [
    ("orta", PAYLOAD["oson"]), ("qiyin", PAYLOAD["oson"]), ("qiyin", PAYLOAD["orta"]),
    ("oson", PAYLOAD["qiyin"]), ("oson", "/srv/portal/maxfiy/flag.txt"),
])
def test_filtrlar_toxtatadi(ali, level, fayl):
    assert not FLAG_RE.search(och(ali, level, fayl))


def test_qiyin_manzil_qatorida_ikki_karra_kodlash(ali):
    ali.daraja("qiyin")
    bir = ali.client.get(URL + "?fayl=%2e%2e%2fmaxfiy%2fflag.txt").get_data(as_text=True)
    ikki = ali.client.get(URL + "?fayl=%252e%252e%252fmaxfiy%252fflag.txt").get_data(as_text=True)
    assert not FLAG_RE.search(bir) and FLAG_RE.search(ikki)


@pytest.mark.parametrize("fayl", [
    "/srv/portal/maxfiy/flag.txt", "../hujjatlar/../maxfiy/flag.txt", "%2fsrv%2fportal%2fmaxfiy%2fflag.txt",
    "x/../../maxfiy/flag.txt", "..", ".", "/", "../hujjatlar", "..%2f..%2f..%2fetc%2fpasswd", "%252e%252e%252fmaxfiy%252fflag.txt",
    "../hujjatlar-boshqa/x", "\x00../maxfiy/flag.txt",
])
def test_xavfsiz_boshqa_variantlar(ali, fayl):
    html = och(ali, "xavfsiz", fayl)
    assert "MAXFIY HUJJAT" not in html and "root:" not in html and "alert-danger" in html


@pytest.mark.parametrize("level", BARCHASI)
@pytest.mark.parametrize("fayl", [
    "../" * 20 + "etc/shadow", "../" * 20 + "proc/self/environ", "../" * 20 + "etc/hostname", "../../../data/secret.key",
    "....//" * 20 + "etc/shadow", "%2e%2e%2f" * 20 + "etc%2fshadow", "secret.key", "\x00", "%00", "%ff", "ё" * 500, "..\\..\\x",
])
def test_haqiqiy_fayllar_oqilmaydi(ali, level, fayl):
    html = och(ali, level, fayl)
    assert "alert-danger" in html and ali.app.config["SECRET_KEY"] not in html


def test_ildizdan_yuqoriga_chiqib_bolmaydi(ali):
    html = och(ali, "oson", "../" * 30 + "etc/passwd")
    assert "portal:x:1000" in html  # soxta passwd
    assert path.SoxtaFS("F").oqi("//etc/passwd").startswith("root:")
