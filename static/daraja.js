// Alohida faylda: qat'iy CSP (script-src 'self') inline onchange'ni taqiqlaydi.
document.querySelector(".level-form select")?.addEventListener("change", (e) => e.target.form.submit());
