# ⚠ ZaifLab

**O'zbek tilidagi ataylab zaif veb-ilova** — veb-xavfsizlikni amalda o'rganish uchun laboratoriya.
DVWA g'oyasida, lekin to'liq o'zbekcha, real hayotga yaqin ssenariylar va flag tizimi bilan.

> ⚠ **Ogohlantirish:** ilova ataylab zaif yozilgan. Uni faqat lokal kompyuterda yoki izolyatsiya
> qilingan o'quv tarmog'ida ishga tushiring. Internetga ochiq serverga **joylashtirmang**.

## Ishga tushirish

**Docker bilan (tavsiya etiladi):**
```bash
docker compose up --build
```
Brauzerda oching: http://127.0.0.1:5000

**Docker'siz** — Python **3.10+** va SQLite **3.35+** kerak (Docker imageda Python 3.14):
```bash
pip install -r requirements.txt
python app.py
```

Birinchi ro'yxatdan o'tgan foydalanuvchi avtomatik **o'qituvchi** bo'ladi va
"O'qituvchi paneli"da talabalar progressini ko'radi.

## Darajalar

| Daraja | Tavsif |
|---|---|
| Oson | Hech qanday himoya yo'q, SQL so'rov va xato xabarlari ko'rinadi |
| O'rta | Oddiy (noto'g'ri) himoya, mijoz tomonidagi cheklovlar |
| Qiyin | Qora ro'yxat filtrlari — chetlab o'tish kerak |
| Xavfsiz | To'g'ri himoyalangan kod — solishtirish uchun |

Har bir darajada **talabaga xos flag** (`ZAIF{...}`) bor — flaglarni bir-biriga uzatib bo'lmaydi.

## Modullar

- [x] SQL Injection — BozorUz do'konida qidiruv
- [x] XSS — mahsulot sharhlari
- [x] IDOR — boshqa mijozning buyurtmasi
- [x] Kuchsiz autentifikatsiya — TezPay
- [x] CSRF — TezPay pul o'tkazmasi
- [x] Fayl yuklash
- [x] Command Injection
- [x] JWT zaifliklari
- [x] SSRF
- [x] Path Traversal

## Arxitektura

```
app.py            — platforma: login, darajalar, flag tekshirish, o'qituvchi paneli (XAVFSIZ kod)
core.py           — baza, autentifikatsiya, flag generatsiyasi
modules/          — laboratoriyalar (ATAYLAB ZAIF kod faqat shu yerda)
  sqli.py
  xss.py
  idor.py
  auth.py
  csrf.py
  upload.py
  cmdi.py
  jwt.py
  ssrf.py
  path.py
templates/, static/
```

Laboratoriyalar har bir so'rov uchun xotirada (`:memory:`) alohida baza yaratadi:
talaba hech narsani buza olmaydi va platformaning haqiqiy bazasiga (parol xeshlari) yeta olmaydi.

## Yangi modul qo'shish

1. `modules/<nom>.py` da Blueprint yarating (`sqli.py` namuna sifatida).
2. `modules/__init__.py` da `MODULES` ro'yxatida `active: True` qiling va `register_modules` ga qo'shing.
3. `templates/<nom>.html` shablonini yozing.

## Muallif

Sherzod Toshpulatov — TATU, Axborot xavfsizligi.
