// varijabla za spremanje svih koraka dobivenih od API
let koraci = [];
// varijabla za praćenje trenutnog koraka (broj)
let trenutniKorak = 0;

// Funkcija koja poziva /api/tls-handshake i sprema rezultat u varijablu
// - koristi fetch()
// - kad dobije odgovor, spremi korake u varijablu
// - aktiviraj gumb "Sljedeći korak"
// - prikaži prvi korak
function dohvatiKorake(){
   fetch('/api/tls-handshake')
      .then(response => response.json())
      .then(data => {
         koraci = data;
         trenutniKorak = 0;
         //gumb "Prethodni korak" je na početku onemogućen
         document.getElementById('btn-prethodni-korak').disabled = true;
         //aktiviraj gumb "Sljedeći korak"
         document.getElementById('btn-sljedeci-korak').disabled = false;
         // prikaži prvi korak
         prikaziKorak();
      });
}

// Funkcija koja prikazuje trenutni korak
// - dohvati trenutni korak iz liste koraka
// - prikaži naziv koraka u naslov-koraka-handshake
// - prikaži objašnjenje u objasnjenje-koraka-handshake
// - prikaži podatke u podaci-koraka-handshake (JSON.stringify za lijepi prikaz)
// - pozovi funkciju za crtanje strelice
function prikaziKorak(){
   let korak = koraci[trenutniKorak];
   document.getElementById('faza-handshake').innerText = korak.faza;
   document.getElementById('naslov-koraka-handshake').innerText = korak.naziv;
   document.getElementById('objasnjenje-koraka-handshake').innerText = korak.objasnjenje;
   document.getElementById('podaci-koraka-handshake').innerHTML = napraviTablicu(korak.podaci, korak.kriptirano);
   crtajStrelicu(korak);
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

// Funkcija koja crta strelicu u dijagram-handshake
// - prima korak kao argument
// - na temelju korak.od i korak.do odluči smjer strelice
// - postavi tekst u strelica-handshake (npr. "→" ili "←")
function crtajStrelicu(korak){
   let strelica = document.getElementById('strelica-handshake');
   if(korak.od === 'klijent' && korak.do === 'server'){
      strelica.innerHTML = `${korak.naziv}
      <span class="strelica-linija desno"></span>`;
   } else if(korak.od === 'server' && korak.do === 'klijent'){
      strelica.innerHTML = `${korak.naziv}
      <span class="strelica-linija lijevo"></span>`;
   } else {
      strelica.innerHTML = '';
   }
}

// Event listener za btn-pokreni-handshake
document.getElementById('btn-pokreni-handshake').addEventListener('click', dohvatiKorake);

// Event listener za btn-sljedeci-korak
// - povećaj trenutni korak za 1
// - pozovi funkciju za prikaz trenutnog koraka
// - ako je zadnji korak, onemogući gumb
document.getElementById('btn-sljedeci-korak').addEventListener('click', () => {
   trenutniKorak++;
   if(trenutniKorak < koraci.length){
      prikaziKorak();
   } else {
      document.getElementById('btn-sljedeci-korak').disabled = true;
   }
   document.getElementById('btn-prethodni-korak').disabled = false;
});

// Event listener za btn-prethodni-korak
// - smanji trenutni korak za 1
// - pozovi funkciju za prikaz trenutnog koraka
document.getElementById('btn-prethodni-korak').addEventListener('click', () => {
    trenutniKorak--;
    prikaziKorak();
    // ako smo na prvom koraku, onemogući prethodni
    if(trenutniKorak === 0){
        document.getElementById('btn-prethodni-korak').disabled = true;
    }
    // aktiviraj sljedeći korak ako je bio disabled
    document.getElementById('btn-sljedeci-korak').disabled = false;
});