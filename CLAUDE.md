# ZaifLab — Claude Code uchun loyiha qoidalari

ZaifLab — o'zbek tilidagi, ataylab zaif yozilgan o'quv veb-ilovasi (DVWA g'oyasida).
Talabalar veb-zaifliklarni xavfsiz, lokal muhitda amalda o'rganadi.
Muallif: Sherzod Toshpulatov (TATU, Axborot xavfsizligi).

## Stack
- Python 3.12, Flask 3, SQLite, Jinja2, oddiy CSS (framework yo'q, JS minimal)
- Docker + docker-compose (port faqat 127.0.0.1 ga bog'langan)
- Tashqi kutubxona qo'shishdan oldin so'ra; imkon qadar standart kutubxona bilan ishla.

## Arxitektura
- `app.py` — platforma: login, daraja tanlash, flag topshirish, o'qituvchi paneli
- `core.py` — baza (`data/platform.db`), `login_required`, `make_flag()` (HMAC, har bir talabaga alohida)
- `modules/<slug>.py` — har bir laboratoriya alohida Flask Blueprint (`url_prefix="/modul/<slug>"`)
- `modules/__init__.py` — `MODULES` ro'yxati (`active: True/False`) va `register_modules()`
- `templates/<slug>.html` — `base.html` dan meros oladi
- **Namuna modul: `modules/sqli.py` + `templates/sqli.html`. Yangi modullar shu tuzilishga aynan mos bo'lsin.**

## Qat'iy qoidalar
1. **Platforma kodi (app.py, core.py, login, flag tekshirish, o'qituvchi paneli) XAVFSIZ bo'lishi shart.**
   Ataylab zaif kod FAQAT `modules/` ichidagi `daraja_oson/orta/qiyin` funksiyalarida bo'ladi.
2. Laboratoriya hech qachon `data/platform.db` ga tegmasin. Lab ma'lumotlari har so'rovda
   xotirada (`:memory:`) yoki vaqtinchalik izolyatsiya qilingan joyda yaratiladi.
3. Laboratoriyadagi zaiflik real tizimga zarar yetkazmasin:
   - Command Injection → haqiqiy shell emas, cheklangan simulyatsiya yoki faqat konteyner ichida, timeout bilan
   - SSRF → faqat ichki soxta servislar (Flask ichidagi `/ichki/...` route'lar), tashqi internetga so'rov yo'q
   - File upload / Path traversal → faqat maxsus sandbox papka, platforma fayllari va `secret.key` o'qilmasin
4. Har bir modulda 4 daraja: `oson`, `orta`, `qiyin`, `xavfsiz`.
   - oson: himoya yo'q, xatolar ko'rinadi
   - orta: noto'g'ri/yuzaki himoya (client-side cheklov, oddiy filtr)
   - qiyin: chetlab o'tiladigan, lekin aqlli himoya (blacklist, noto'liq tekshiruv)
   - xavfsiz: to'g'ri himoya — hujum ishlamasligi shart
5. Har bir yechiladigan darajada flag `core.make_flag(user_id, slug, level)` orqali olinadi.
6. Har bir modul sahifasida: o'zbekcha nazariya (OWASP toifasi bilan), 3–4 ta ketma-ket maslahat
   (har daraja uchun alohida), `inspect.getsource()` orqali joriy daraja kodi.
7. Barcha UI matnlari **o'zbek tilida (lotin)**. Kod ichidagi o'zgaruvchilar inglizcha yoki o'zbekcha bo'lishi mumkin, lekin izchil.
8. Ssenariylar to'qima tashkilotlar: BozorUz (do'kon), TezPay (to'lov), Universitet portali. Haqiqiy kompaniya nomlarini ishlatma.

## Tekshirish (har bir modul uchun majburiy)
`tests/` papkasida pytest testlari:
- har bir yechiladigan daraja uchun ishlaydigan hujum payload'i flagni chiqarishi
- `xavfsiz` darajada o'sha payload ishlamasligi
- flag topshirilganda `solves` jadvaliga yozilishi
- bir talabaning flagi boshqasi uchun qabul qilinmasligi
Test `ZAIFLAB_DATA` ni vaqtinchalik papkaga yo'naltirsin. Ishni tugatishdan oldin `pytest` ni ishga tushir.

## Ishga tushirish
```
pip install -r requirements.txt && python app.py      # http://127.0.0.1:5000
docker compose up --build
pytest -q
```
