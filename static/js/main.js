// Inicijalizacija aplikacije kad se stranica učita
document.addEventListener('DOMContentLoaded', function() {
   // Logika za prebacivanje između kartica (TLS Handshake / MITM Napad)
    // Prikaz prve kartice (TLS Handshake) i sakrivanje druge (MITM Napad)
    document.getElementById('sekcija-handshake').style.display = 'block';
    document.getElementById('sekcija-mitm').style.display = 'none';
      // Dodavanje event listenera za kartice
      document.getElementById('btn-handshake').addEventListener('click', function() {
         document.getElementById('sekcija-handshake').style.display = 'block';
         document.getElementById('sekcija-mitm').style.display = 'none';
      });
      document.getElementById('btn-mitm').addEventListener('click', function() {
         document.getElementById('sekcija-handshake').style.display = 'none';
         document.getElementById('sekcija-mitm').style.display = 'block';
      });
});


