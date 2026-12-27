// varijabla za spremanje svih koraka dobivenih od API-a
let koraciMitm = [];
// varijabla za praćenje trenutnog koraka (broj)
let trenutniKorakMitm = 0;

// Funkcija koja poziva /api/mitm-attack i sprema rezultat u varijablu
// - koristi fetch()
// - kad dobije odgovor, spremi korake u varijablu
// - aktiviraj gumb "Sljedeći korak" (btn-sljedeci-korak-mitm)
// - prikaži prvi korak
function dohvatiKorakeMitm(){
   fetch('/api/mitm-attack')
      .then(response => response.json())
      .then(data => {
         koraciMitm = data;
         trenutniKorakMitm = 0;
         //gumb "Prethodni korak" je na početku onemogućen
         document.getElementById('btn-prethodni-korak-mitm').disabled = true;
         //aktiviraj gumb "Sljedeći korak"
         document.getElementById('btn-sljedeci-korak-mitm').disabled = false;
         // prikaži prvi korak
         prikaziKorakMitm();
      });
}

// Funkcija koja prikazuje trenutni korak
// - dohvati trenutni korak iz liste koraka
// - prikaži naziv koraka u naslov-koraka-mitm
// - prikaži objašnjenje u objasnjenje-koraka-mitm
// - prikaži podatke u podaci-koraka-mitm (JSON.stringify za lijepi prikaz)
// - pozovi funkciju za crtanje strelice
function prikaziKorakMitm(){
   let korak = koraciMitm[trenutniKorakMitm];
   document.getElementById('faza-mitm').innerText = korak.faza;
   document.getElementById('naslov-koraka-mitm').innerText = korak.naziv;
   document.getElementById('objasnjenje-koraka-mitm').innerText = korak.objasnjenje;
   document.getElementById('podaci-koraka-mitm').innerHTML = napraviTablicu(korak.podaci, korak.kriptirano);
   crtajStrelicuMitm(korak);
}

function napraviTablicu(podaci, kriptirano) {
   let html = '<div class="podaci-tablica">';
   for (let kljuc in podaci) {
      let vrijednost = podaci[kljuc];
      // ako je objekt, pretvori u string
      if (typeof vrijednost === 'object') vrijednost = JSON.stringify(vrijednost, null, 2);
      let klasa = kriptirano && kljuc === 'ciphertext' ? 'kriptirano' : '';
      if (kljuc === 'napomena' || kljuc === 'upozorenje') klasa = 'opasnost';
      html += `
         <div class="podaci-red">
            <div class="podaci-kljuc">${kljuc}</div>
            <div class="podaci-vrijednost ${klasa}">${vrijednost}</div>
         </div>`;
   }
   html += '</div>';
   return html;
}
// Funkcija koja crta strelicu u dijagram-mitm
// - prima korak kao argument
// - na temelju korak.od i korak.do odluči smjer strelice
// - postavi tekst u strelica-handshake (npr. "→" ili "←")
function crtajStrelicuMitm(korak){
   let strelicaKlijent = document.getElementById('strelica-klijent-mitm');
   let strelicaServer = document.getElementById('strelica-mitm-server');
   if(korak.od == 'klijent' && korak.do == 'napadac'){
      strelicaKlijent.innerHTML = `${korak.naziv}<div class="strelica-linija desno"></div>`;
      strelicaServer.innerHTML = '';
   }
   else if (korak.od == 'napadac' && korak.do == 'server'){
      strelicaKlijent.innerHTML = '';
      strelicaServer.innerHTML = `${korak.naziv} <div class="strelica-linija desno"></div>`;
   }
   else if (korak.od == 'server' && korak.do == 'napadac'){
      strelicaKlijent.innerHTML = '';
      strelicaServer.innerHTML = `${korak.naziv} <div class="strelica-linija lijevo"></div>`;
   }else if (korak.od == 'napadac' && korak.do == 'klijent'){
      strelicaKlijent.innerHTML = `${korak.naziv}<div class="strelica-linija lijevo"></div>`;
      strelicaServer.innerHTML = '';
   }
   else {
      strelicaKlijent.innerHTML = '';
      strelicaServer.innerHTML = '';
   }
}

// Event listener za btn-pokreni-mitm
document.getElementById('btn-pokreni-mitm').addEventListener('click', dohvatiKorakeMitm);

// Event listener za btn-sljedeci-korak-mitm
// - povećaj trenutni korak za 1
// - pozovi funkciju za prikaz trenutnog koraka
// - ako je zadnji korak, onemogući gumb
document.getElementById('btn-sljedeci-korak-mitm').addEventListener('click', () => {
   trenutniKorakMitm++;
   if(trenutniKorakMitm < koraciMitm.length){
      prikaziKorakMitm();
   } else {
      document.getElementById('btn-sljedeci-korak-mitm').disabled = true;
   }
   document.getElementById('btn-prethodni-korak-mitm').disabled = false;
});

// Event listener za btn-prethodni-korak-mitm
// - smanji trenutni korak za 1
// - pozovi funkciju za prikaz trenutnog koraka
document.getElementById('btn-prethodni-korak-mitm').addEventListener('click', () => {
    trenutniKorakMitm--;
    prikaziKorakMitm();
    // ako smo na prvom koraku, onemogući prethodni
    if(trenutniKorakMitm === 0){
        document.getElementById('btn-prethodni-korak-mitm').disabled = true;
    }
    // omogući sljedeći korak jer idemo unazad
    document.getElementById('btn-sljedeci-korak-mitm').disabled = false;
});