"""Platforma (app.py) testlari: flag topshirish."""
import pytest

import core
from app import MAX_FLAG_UZUNLIGI


@pytest.mark.parametrize("flag", [
    "ZAIF{привет}", "Байроқ", "ўқғҳ", "🚩", "ZAIF{🎉🎉🎉}", "ZAIF{ё}" * 10, "\x00", "a" * 5000, "ў" * 5000,
])
def test_gayrioddiy_flag_500_bermaydi(ali, flag):
    assert "Flag noto'g'ri" in ali.topshir(flag)
    assert ali.yechilgan() == set()


def test_notogri_utf8_flag_500_bermaydi(ali):
    resp = ali.client.post("/flag", data=b"module=sqli&flag=%ff%fe%ed%a0%80",
                           content_type="application/x-www-form-urlencoded")
    assert resp.status_code == 302


def test_flag_uzunligi_chegarasi(ali, monkeypatch):
    chaqiruv = []
    monkeypatch.setattr(core, "make_flag", lambda *a: chaqiruv.append(a) or "ZAIF{0}")
    ali.topshir("a" * (MAX_FLAG_UZUNLIGI + 1))
    assert chaqiruv == []  # uzun flag umuman solishtirilmaydi
    ali.topshir("a" * MAX_FLAG_UZUNLIGI)
    assert len(chaqiruv) == 3


def test_chetidagi_boshliqli_togri_flag_qabul_qilinadi(ali):
    assert "To'g'ri!" in ali.topshir(f"  {ali.flag('oson')} \n")
