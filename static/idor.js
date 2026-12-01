// "Hozirgina sotib olindi" vidjeti
const vidjet = document.querySelector("#oxirgi");
if (vidjet) {
  fetch(vidjet.dataset.url)
    .then((r) => r.json())
    .then((rows) => { vidjet.textContent = rows.map((b) => b.mahsulot).join(" · "); });
}
