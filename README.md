# ⚠ ZaifLab

**O'zbek tilidagi ataylab zaif veb-ilova** — veb-xavfsizlikni amalda o'rganish uchun laboratoriya.
DVWA g'oyasida, lekin to'liq o'zbekcha, real hayotga yaqin ssenariylar va flag tizimi bilan.

> ## ⚠ Ogohlantirish
> - Ilova **ataylab zaif** yozilgan. Uni faqat lokal kompyuterda yoki izolyatsiya qilingan o'quv
>   tarmog'ida ishga tushiring. Internetga ochiq serverga **joylashtirmang**.
> - O'rganilgan usullarni faqat **o'zingizga tegishli yoki yozma ruxsat berilgan** tizimlarda qo'llang.
>   Ruxsatsiz kirish qonunga xilof.
> - Aloqa HTTP orqali (shifrlanmagan). Boshqa joyda ishlatadigan **haqiqiy parolingizni kiritmang**.
> - Barcha tashkilotlar (BozorUz, TezPay, Universitet portali) va shaxslar to'qima.

## Skrinshotlar

| Bosh sahifa va reyting | Laboratoriya (SQL Injection, oson) |
|---|---|
| ![Bosh sahifa](docs/skrinshotlar/bosh-sahifa.png) | ![Laboratoriya](docs/skrinshotlar/laboratoriya.png) |

| "Xavfsiz" daraja va tuzatish | O'qituvchi paneli |
|---|---|
| ![Xavfsiz daraja](docs/skrinshotlar/xavfsiz-daraja.png) | ![O'qituvchi paneli](docs/skrinshotlar/oqituvchi-paneli.png) |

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

Birinchi ro'yxatdan o'tgan foydalanuvchi avtomatik **o'qituvchi** bo'ladi. Shuning uchun ilovani
talabalarga ochishdan **oldin** o'zingiz ro'yxatdan o'ting.

## Darajalar

| Daraja | Ball | Tavsif |
|---|---|---|
| Oson | 1 | Himoya yo'q, xatolar ko'rinadi |
| O'rta | 2 | Yuzaki himoya: oddiy filtr yoki mijoz tomonidagi cheklov |
| Qiyin | 3 | Aqlliroq, lekin chetlab o'tiladigan himoya |
| Xavfsiz | — | To'g'ri himoyalangan kod va "Qanday tuzatildi?" bo'limi |

Har bir darajada **talabaga xos flag** (`ZAIF{...}`) bor — flaglarni bir-biriga uzatib bo'lmaydi.
Bosh sahifadagi reyting ball bo'yicha tuziladi, teng bo'lsa shu ballga oldin yetgan yuqorida turadi.

## Modullar

| Modul | Ssenariy | Oson | O'rta | Qiyin | OWASP 2021 |
|---|---|---|---|---|---|
| SQL Injection | BozorUz qidiruvi | matnli in'eksiya | raqamli maydon | filtrni chetlab o'tish | A03 |
| XSS | BozorUz sharhlari | reflected va stored | event handler | atribut in'eksiyasi | A03 |
| IDOR | BozorUz buyurtmalari | ketma-ket raqam | base64 | sizib chiqqan UUID | A01 |
| Kuchsiz autentifikatsiya | TezPay kirish | brute-force | login enumeratsiyasi | taxminiy tiklash tokeni | A07 |
| CSRF | TezPay o'tkazmasi | GET so'rov | Referer tekshiruvi | bog'lanmagan token | A01 |
| Fayl yuklash | Universitet profil rasmi | tekshiruvsiz | Content-Type | qora ro'yxat va sarlavha | A04 |
| Command Injection | TezPay admin ping | `;` | quvur | `$()` va `${IFS}` | A03 |
| JWT zaifliklari | Universitet API | alg=none | kuchsiz sir | kid almashtirish | A02 |
| SSRF | BozorUz rasm yuklash | to'g'ridan-to'g'ri | nom tekshiruvi | IP yozuvlari | A10 |
| Path Traversal | Universitet hujjatlari | `../` | `....//` | URL-encoding | A01 |

## O'qituvchi uchun

- **Progress jadvali** va **CSV eksport** (Excel uchun UTF-8, har bir daraja yechilgan vaqti bilan).
- **Parolni tiklash:** vaqtinchalik parol bir marta ko'rsatiladi, talabaning sessiyalari yopiladi va u
  kirgach parolni almashtirishi shart.
- **Bloklangan hisoblar:** login xatolari (login + manba: IP yoki tanish qurilma) bo'yicha progressiv kechiktiriladi: 1, 2, 4 ... 60 soniya,
  15 daqiqa xatosiz o'tsa noldan. Panelda hozir kutayotgan yoki kamida 3 marta adashgan hisoblar ko'rinadi,
  «Ochish» tugmasi kutishni barcha manbalar uchun bekor qiladi va tanish qurilmalarni unutadi
  (parol va sessiyalarga tegmaydi).
- **Tanish qurilma:** muvaffaqiyatli kirgan brauzer 30 kunlik imzolangan `qurilma` cookie'sini oladi (OWASP device
  cookie). Undan kelgan urinishlar alohida sanaladi: begona qurilmadagi xatolar egasining kirishiga ta'sir qilmaydi.
  Parol almashganda, tiklanganda yoki «Ochish» bosilganda shu loginning barcha cookie'lari bekor bo'ladi. Bitta
  brauzerda bir nechta kishi ishlasa, faqat oxirgi kirgani tanish hisoblanadi.
- O'qituvchi parolini unutsa, serverda:
  ```bash
  docker compose exec zaiflab python -c "import app, secrets
  with app.app.app_context():
      p = secrets.token_urlsafe(9); u = app.core.get_db().execute('SELECT id, username FROM users WHERE is_teacher = 1').fetchone()
      app.parol_ornat(u['id'], p, almashtirish=True); app.core.urinish_tozala(u['username']); print(p)"
  ```

## Xavfsizlik va izolyatsiya

Ataylab zaif kod faqat `modules/` dagi `daraja_oson/orta/qiyin` funksiyalarida.

- **Laboratoriyalar** haqiqiy shell, tarmoq yoki fayl tizimiga tegmaydi: buyruqlar, servislar, fayllar va
  "PHP" xotirada taqlid qilinadi. Holat kerak bo'lsa, `platform.db` dan alohida `data/lab_*` da saqlanadi.
- **Platforma:** sessiya va huquqlar har so'rovda bazadan tekshiriladi, login xatolari progressiv kechiktiriladi, boshqa saytdan
  kelgan POST rad etiladi, CSP va boshqa himoya headerlari qo'yilgan.
- **Konteyner:** root emas, faqat o'qiladigan fayl tizimi, imtiyozlar olib tashlangan.

### Mijoz IP'si

IP faqat TCP ulanishdan olinadi. `X-Forwarded-For`, `X-Real-IP`, `Forwarded` kabi headerlarga ilova ham, gunicorn ham
(`gunicorn.conf.py`) ishonmaydi. Oldiga teskari proxy qo'yilsa, hamma mijoz proxy IP'si bilan ko'rinadi.

| Rejim | Ilova ko'radigan IP | Holat |
|---|---|---|
| `127.0.0.1:5000:5000` (standart), shu kompyuterdan | Docker tarmog'i shlyuzi (masalan, `172.18.0.1`), hamma uchun bitta | tekshirilgan (Linux, Docker Engine) |
| `5000:5000`, boshqa qurilmadan, Linux + Docker Engine, IPv4 | mijozning haqiqiy IP'si kutiladi (iptables DNAT manbani o'zgartirmaydi) | **tekshirilmagan** |
| `5000:5000`, Docker Desktop, rootless Docker, IPv6 yoki `userland-proxy` orqali | shlyuz/proxy IP'si bo'lishi mumkin | **tekshirilmagan** |

O'zingiz tekshirish: boshqa qurilmadan mavjud loginga xato parol kiriting va darhol o'qituvchi panelidagi «Bloklangan
hisoblar»ning «Manba» ustuniga qarang. U yerda shlyuz IP'si chiqsa, hamma mijoz bitta IP hisobida sanalyapti:
tanish qurilmalar himoyalangan, lekin birinchi marta kirayotganlar bir-birining xatosi uchun (ko'pi bilan 60 s) kutadi.

Zaxira nusxa: `data/` (yoki `zaiflab-data` volume). `secret.key` yo'qolsa, barcha flaglar o'zgaradi.

## Testlar

```bash
pip install -r requirements.txt pytest
pytest -q                      # to'liq to'plam ~10 daqiqa
pytest -q tests/test_sqli.py   # bitta modul
```

## Arxitektura

```
app.py            — platforma: login, darajalar, flag, reyting, o'qituvchi paneli (XAVFSIZ kod)
core.py           — baza, sessiya, huquqlar, login kechiktirishi, flag generatsiyasi
modules/          — 10 ta laboratoriya (ATAYLAB ZAIF kod faqat shu yerda)
templates/        — sahifalar; templates/tuzatish/ — "Qanday tuzatildi?" bo'limlari
static/           — CSS, JS va lug'atlar
tests/            — pytest testlari
data/             — baza va maxfiy kalit (git'ga va imagega kirmaydi)
```

## Yangi modul qo'shish

1. `modules/<nom>.py` da Blueprint yarating (`sqli.py` namuna sifatida).
2. `modules/__init__.py` da `MODULES` ro'yxatida `active: True` qiling va `register_modules` ga qo'shing.
3. `templates/<nom>.html` shablonini va `templates/tuzatish/<nom>.html` bo'limini yozing.
4. `tests/test_<nom>.py` testlarini yozing va `pytest` ni ishga tushiring.

## Muallif

Sherzod Toshpulatov — TATU, Axborot xavfsizligi.
