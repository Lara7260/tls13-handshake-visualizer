import os
import json
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives import serialization, hashes, hmac
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

#funkcija koja generira n slucajnih bajtova i vraca ih kao hex string
def generate_random_bytes(length = 32):
   return os.urandom(length).hex()

#funkcija koja generira par kljuceva (privatni kljuc, javni kljuc kao hex)
def generate_key_pair():
   #generiranje privatnog kljuca - svaki put dobijemo potpuno novi kljuc
   #iz privatnog kljuca dobijemo javni kljuc
   #pretvara javni kljuc u sirove bajtove kako bi ga mogli poslati preko mreze
   #raw format - cisti bajtove bez ikakvih dodatnih informacija

   private_key = X25519PrivateKey.generate()
   public_key = private_key.public_key()
   public_bytes = public_key.public_bytes(
      encoding=serialization.Encoding.Raw,
      format=serialization.PublicFormat.Raw 
   )
   return private_key, public_bytes.hex()

#funkcija koja prima privatni i javni kljuc i racuna zajednicki tajni kljuc
def compute_shared_secret (private_key, peer_public_hex):
   #pretvaranje javng kljuca iz hex formata u raw bajtove
   #kreiranje javnog kljuca objekta iz raw bajtova
   #racunanje zajednickog tajnog kljuca koristeci privatni kljuc i javni kljuc peer-a
   
   peer_public_hex = bytes.fromhex(peer_public_hex)
   peer_public_key = X25519PublicKey.from_public_bytes(peer_public_hex)
   shared_secret = private_key.exchange(peer_public_key)
   return shared_secret.hex()

#funkcija koja implementira HKDF expand label funkciju specificnu za TLS 1.3
def hkdf_expand_label(secret, label, context, length):
   #ako je secret ili context u hex formatu, pretvori ga u raw bajtove
   #kreiranje sa prefiksom "tls13" kako bi se dobio jedinstveni label za HKDF expand funkciju
   #struktura info polja za HKDF expand funkciju - sastoji se od duzine outputa, duzine label-a, sam label, duzine context-a i sam context
   #kreiranje HKDFExpand objekta koristeci SHA256 kao hash funkciju, zeljenu duzinu outputa i info polje

   if isinstance(secret, str):
      secret = bytes.fromhex(secret)
   if isinstance(context, str):
      context = bytes.fromhex(context)
   full_label = b"tls13 " + label.encode()
   info = (
      length.to_bytes(2, 'big') +
      len(full_label).to_bytes(1, 'big') + full_label +
      len(context).to_bytes(1, 'big') + context
   )
   hkdf = HKDFExpand(
      algorithm=hashes.SHA256(),
      length=length,
      info=info
   )
   return hkdf.derive(secret).hex()

#funkcija koja vraca pseudoslucajni kljuc (PRK)
def hkdf_extract(salt, ikm):
   #ako je slat ili ikm u hex formatu, pretvori ga u raw bajtove
   #kreiranje HMAC objekta koristeci salt kao kljuc i SHA256 kao hash funkciju
   #update HMAC objekta sa input keying material (ikm)

   if isinstance(salt, str):
      salt = bytes.fromhex(salt)
   if isinstance(ikm, str):
      ikm = bytes.fromhex(ikm)
   h = hmac.HMAC(salt, hashes.SHA256())
   h.update(ikm)
   return h.finalize().hex()

#funkcija koja derivira sve kljuceve potrebne za handshake fazu TLS 1.3 koristeci shared secret dobiven ECDHE razmjenom kljuceva
def derive_handshake_secrets (shared_secret_hex):
   #incijalizacija s nulama prema TLS 1.3. specifikaciji
   #izvodi early secret iz nula - prva faza HKDF-a
   #derivira vrijednost koja odvaja faze ključeva
   #izvodi handshake secret iz shared secreta dobivenog ECDHE razmjenom
   #izvodi traffic secret za klijenta i servera
   
   zeros_32 = "00" * 32
   early_secret = hkdf_extract("00" * 32, zeros_32)
   derived = hkdf_expand_label(early_secret, "derived", b"", 32)
   handshake_secret = hkdf_extract(derived, shared_secret_hex)
   client_hs_traffic = hkdf_expand_label(handshake_secret, "c hs traffic", b"", 32)
   server_hs_traffic = hkdf_expand_label(handshake_secret, "s hs traffic", b"", 32)
   #izvodi ključeve za enkripciju (16 bajta za AES-128)
   client_write_key = hkdf_expand_label(client_hs_traffic, "key", b"", 16)
   server_write_key = hkdf_expand_label(server_hs_traffic, "key", b"", 16)
   #izvodi inicijalizacijske vektore (12 bajta za AES-GCM)
   client_write_iv = hkdf_expand_label(client_hs_traffic, "iv", b"", 12)
   server_write_iv = hkdf_expand_label(server_hs_traffic, "iv", b"", 12)
   return {
      "early_secret": early_secret,
      "handshake_secret": handshake_secret,
      "client_hs_traffic": client_hs_traffic,
      "server_hs_traffic": server_hs_traffic,
      "client_write_key": client_write_key,
      "server_write_key": server_write_key,
      "client_write_iv": client_write_iv,
      "server_write_iv": server_write_iv
   }

#funkcija koja enkriptira plaintext koristeci AES-GCM algoritam i kljuceve dobivene iz TLS 1.3 handshakea
def aes_gcm_encrypt(key_hex, iv_hex, plaintext):
   #pretvaranje kljuca i iv iz hex u raw bajtove
   #kreiranje AESGCM objekta s kljucem
   #provjera je li plaintext string ili bytes
   #enkripcija plaintexta koristeći AES-GCM i vraćanje rezultata kao hex string
   
   key = bytes.fromhex(key_hex)
   iv = bytes.fromhex(iv_hex)
   aesgcm = AESGCM(key)
   if isinstance(plaintext, str):
      plaintext = plaintext.encode()
   ciphertext = aesgcm.encrypt(iv, plaintext, None)
   return ciphertext.hex()

#funkcija koja dekriptira ciphertext koristeci AES-GCM algoritam i kljuceve dobivene iz TLS 1.3 handshakea
def aes_gcm_decrypt(key_hex, iv_hex, ciphertext_hex):
   #pretvaranje kljuca i iv iz hex u raw bajtove
   #pretvaranje ciphertexta iz hex u raw bajtove
   #kreiranje AESGCM objekta s kljucem
   #dekripcija ciphertexta koristeći AES-GCM

   key= bytes.fromhex(key_hex)
   iv = bytes.fromhex(iv_hex)
   ciphertext = bytes.fromhex(ciphertext_hex)
   aesgcm = AESGCM(key)
   plaintext = aesgcm.decrypt(iv, ciphertext, None)
   return plaintext.decode()

#funkcija koja konstruira nonce za AES-GCM enkripciju 
def construct_nonce(write_iv_hex, seq_num):
   #provjera je li seq_num prevelik
   #nonce se dobiva XOR-om write_iv i sekvencijskog broja (koji se pretvara u 12 bajtova)
   
   if seq_num >= 2**64:
      raise ValueError("Sequence number exceeds maximum value of 2^64")
   nonce = bytes.fromhex(write_iv_hex) ^ seq_num.to_bytes(12, 'big')
   return nonce.hex()

#funkcija uziam sve poruke i izračunava njihov SHA256 hash
def compute_transcript_hash(messages):
   #kreiranje hash objekta koristeci SHA256
   #itercija kroz sve poruke i update hash objekta sa svakom porukom (pretvorenom u bytes)
   
   hash_obj = hashes.Hash(hashes.SHA256())
   for msg in messages:
      if isinstance(msg, str):
         msg = msg.encode()
      hash_obj.update(msg)
   return hash_obj.finalize().hex()

#funkcija koja derivira kljuceve za aplikacijske podatke nakon zavrsetka handshakea koristeci handshake secret i hash svih poruka iz handshakea
def derive_application_secrets(handshake_secret):
   zeros_32 = "00" * 32
   derived = hkdf_expand_label(handshake_secret, "derived", b"", 32)
   master_secret = hkdf_extract(derived, zeros_32)
   client_app_traffic = hkdf_expand_label(master_secret, "c ap traffic", b"", 32)
   server_app_traffic = hkdf_expand_label(master_secret, "s ap traffic", b"", 32)
   client_app_key = hkdf_expand_label(client_app_traffic, "key", b"", 16)
   client_app_iv  = hkdf_expand_label(client_app_traffic, "iv",  b"", 12)
   server_app_key = hkdf_expand_label(server_app_traffic, "key", b"", 16)
   server_app_iv  = hkdf_expand_label(server_app_traffic, "iv",  b"", 12)
   return {
      "client_app_traffic": client_app_traffic,
      "server_app_traffic": server_app_traffic,
      "client_app_key": client_app_key,
      "client_app_iv": client_app_iv,
      "server_app_key": server_app_key,
      "server_app_iv": server_app_iv
   }

#funkcija koja izracunava finished MAC koristeci secret i hash svih poruka iz handshakea
def compute_finished_mac(secret_hex, transcript_hex):
   #deriviraj finished_key iz secret_hex
   #izracunaj HMAC
   #vrati rezultat kao hex string

   finished_key = hkdf_expand_label(secret_hex, "finished", b"", 32)
   h = hmac.HMAC(bytes.fromhex(finished_key), hashes.SHA256())
   h.update(bytes.fromhex(transcript_hex))
   return h.finalize().hex()

#funkcija koja simulira cijeli TLS 1.3 handshake i vraca listu koraka sa svim detaljima
def run_tls_handshake():
   steps = []

   # FAZA 1: USPOSTAVA VEZE I DOGOVOR PARAMETARA
   
   #KORAK 1: ClientHello (akcija: Klijent šalje svoj javni ključ i mogućnosti)
   # - Klijent generira client_random (32 bajta slučajnih brojeva)
   # - Klijent generira ECDHE par ključeva (privatni ostaje tajno, javni se šalje)
   # - Klijent šalje popis svih cipher suite-a koje može koristiti
   # VAŽNO: Ovo nije kriptirano jer se server i klijent još nisu sporazumjeli o ključu!

   client_random = generate_random_bytes()
   client_private, client_public = generate_key_pair()
   steps.append({
      "faza": "FAZA 1: Uspostava veze i dogovor parametara",
      "korak": 1,
      "naziv": "ClientHello",
      "od": "klijent",
      "do": "server",
      "kriptirano": False,
      "podaci": {
         "client_random": client_random,
         "client_public": client_public,
         "cipher_suites": "TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256"
      },
      "objasnjenje":"Klijent počinje TLS handshake. Šalje slučajnu vrijednost, svoj javni ECDHE ključ i popis algoritama koje može koristiti. Server će odabrati najbolji kriptografski algoritam."
   })

   #KORAK 2: ServerHello (akcija: Server šalje svoj javni ključ i odabire algoritam)
   # - Server generira server_random (32 bajta slučajnih brojeva)
   # - Server generira ECDHE par ključeva
   # - Server odabire jedan cipher suite iz klijentova popisa - obično najsigurnije koji oboje podržavaju
   # KAKO ALGORITAM? Server gleda što je klijent ponudio i bira najbolji. Npr:
   #   - TLS_AES_128_GCM_SHA256: 128-bit AES za enkripciju + SHA256 za hashing
   #   - Ako server ima samo TLS_AES_256, on šalje taj, klijent mora prihvatiti ili prekinuti
   # Simulacija odabira cipher suite-a
   klijent_lista = ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"]
   server_lista = ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"]

# Server odabire prvi cipher suite koji oboje podržavaju
   odabrani_cipher = next(c for c in klijent_lista if c in server_lista)
   server_random = generate_random_bytes()
   server_private, server_public = generate_key_pair()
   steps.append({
      "faza": "FAZA 1: Uspostava veze i dogovor parametara",
      "korak": 2,
      "naziv": "ServerHello",
      "od": "server",
      "do": "klijent",
      "kriptirano": False,
      "podaci": {
         "server_random": server_random,
         "server_public": server_public,
         "klijent_ponudio": klijent_lista,
         "server_podrzava": server_lista,
         "odabrani_cipher": odabrani_cipher,
         "odabir_logika": "Server odabire prvi kriptografski algoritam s klijentove liste koji i sam podržava"
      },
      "objasnjenje":"Server odgovara. Šalje svoju slučajnu vrijednost, svoj javni ECDHE ključ, i odabire jedan kriptografski algoritam (TLS_AES_128_GCM_SHA256). Sada su server i klijent spremni za Key Exchange."
   })

   # FAZA 1: USPOSTAVA VEZE I DOGOVOR PARAMETARA - KEY EXCHANGE (ECDH - Elliptic Curve Diffie-Hellman)
   
   #KORAK 3a: ECDH PODKORAK 1 - Klijent izračuna shared secret
   # - Klijent ima: svoj privatni ključ (client_private) i serverov javni ključ (server_public iz koraka 2)
   # - Klijent koristi formulu: shared_secret = ECDH(client_private, server_public)
   # - Rezultat je 32-bajtni tajni broj koji samo klijent i server znaju
   # - Server ima: svoj privatni ključ (server_private) i klijentov javni ključ (client_public iz koraka 1)
   # - Server koristi formulu: shared_secret = ECDH(server_private, client_public)
   # - Rezultat: Oba će dobiti istu vrijednost! To je svojstvo ECDH-a.

   shared_secret = compute_shared_secret(client_private, server_public)
   
   steps.append({
      "faza": "FAZA 1: Uspostava veze i dogovor parametara",
      "korak": 3,
      "naziv": "ECDH - Izračun Shared Secret",
      "od": "klijent/server",
      "do": "klijent/server",
      "kriptirano": False,
      "podaci": {
         "shared_secret": shared_secret
      },
      "objasnjenje":"ECDH (Elliptic Curve Diffie-Hellman): Klijent koristi svojoj privatni ključ + serverov javni ključ → shared secret. Server koristi svoj privatni ključ + klijentov javni ključ → isti shared secret. Nikad se privatni ključevi ne šalju, samo javni. Samo ti koji imaju privatne ključeve mogu izračunati shared secret."
   })

   #KORAK 3b: HKDF - Derivacija Handshake Ključeva
   # - Iz 32-bajtnog shared secreta trebam derivirati pet ključeva:
   #   1. client_write_key (16 bajtova) - za enkripciju klijentovih poruka
   #   2. server_write_key (16 bajtova) - za enkripciju serverovih poruka
   #   3. client_write_iv (12 bajtova) - inicijalizacijski vektor za klijenta
   #   4. server_write_iv (12 bajtova) - inicijalizacijski vektor za servera
   # - HKDF (HMAC-based Key Derivation Function) sigurno proširi mali shared secret u više ključeva
   # - Koristi SHA256 hash funkciju za dodatnu sigurnost
   
   secrets = derive_handshake_secrets(shared_secret)
   
   steps.append({
      "faza": "FAZA 1: Uspostava veze i dogovor parametara",
      "korak": 4,
      "naziv": "HKDF - Derivacija Handshake Ključeva",
      "od": "klijent/server",
      "do": "klijent/server",
      "kriptirano": False,
      "podaci": {
         "shared_secret": shared_secret,
         "handshake_secret": secrets["handshake_secret"],
         "client_write_key": secrets["client_write_key"],
         "client_write_iv": secrets["client_write_iv"],
         "server_write_key": secrets["server_write_key"],
         "server_write_iv": secrets["server_write_iv"]
      },
      "objasnjenje":"HKDF procesira shared secret i generira odvojene ključeve za enkripciju i inicijalizacijske vektore. Od sada se sve poruke mogu kriptirati sa AES-128-GCM!"
   })

   #zaključak prve faze
   steps.append({
   "faza": "FAZA 1: Uspostava veze i dogovor parametara",
   "korak": "5",
   "naziv": "Zaključak: Uspostava veze završena",
   "od": "analiza",
   "do": "analiza",
   "kriptirano": False,
   "podaci": {
      "postignuto": "Klijent i server su se predstavili i dogovorili algoritme (ClientHello, ServerHello,  TLS_AES_128_GCM_SHA256).\nRazmijenjeni su javne ECDHE ključevi i derivirani su encryption ključevi za AES-128-GCM (HKDF, ECDH)"
   },
   "objasnjenje": "Uspostava veze je završena. Klijent i server sada imaju identične ključeve za enkripciju bez da su ih ikad direktno razmijenili. ECDH osigurava da samo oni sa privatnim ključevima znaju shared secret."
   })
   
   # FAZA 2: AUTENTIFIKACIJA I RAZMJENA KLJUČEVA (Certifikat i Verifikacija)
   
   #KORAK 6: EncryptedExtensions (akcija: Server šalje dodatne opcije, KRIPTIRANE)
   # - Server šalje proširenja (extension) koja su aktivna
   # - Ovo je primjer kriptirane poruke - sada se koriste ključevi iz HKDF-a
   # - Klijent mora znati server_write_key da dekriptira

   dummy_extensions = "SNI: example.com, Supported Versions: TLS 1.3, Key Share: X25519"
   extensions_ciphertext = aes_gcm_encrypt(secrets["server_write_key"], secrets["server_write_iv"], dummy_extensions)
   steps.append({
      "faza": "FAZA 2: Autentifikacija i razmjena ključeva",
      "korak": 6,
      "naziv": "EncryptedExtensions",
      "od": "server",
      "do": "klijent",
      "kriptirano": True,
      "podaci": {
         "plaintext": dummy_extensions,
         "ciphertext": extensions_ciphertext
      },
      "objasnjenje":"Server šalje kriptirane opcije. Ovo je važno: sada se prvi put koristi enkripcija sa AES-128-GCM ključevima. Napadač nije mogao dekriptirati jer nema shared secret (nema privatnih ključeva)."
   })

   #KORAK 7: Certificate (akcija: Server dokazuje identitet sa certifikatom)
   # - Server generira "primjer" X.509 certifikata (u stvarnosti bi bio pravi cert od CA)
   # - Certifikat sadrži: DN (Common Name=example.com), CA info, javni ključ servera, validnost, digitalni potpis CA-a
   # - NAPOMENA: Ovo je demonstracijski certifikat. Pravi TLS koristi certifikate potpisane od Trusted Certificate Authority (npr. DigiCert, Let's Encrypt)
   # - Poruka je kriptirana sa server_write_key + server_write_iv
   # - Klijent mora vjerovati CA koji je potpisao certifikat - bez toga može biti MITM napad!

   cert = {
      "subject": "CN=example.com",
      "issuer": "CN=Example CA",
      "valid_from": "2026-01-01",
      "valid_to": "2028-01-01",
      "public_key": server_public,
      "napomena": "Ovo je primjer certifikata za demonstraciju.U stvarnom TLS-u,certifikat je potpisao trusted CA!"
   }

   cert_json = json.dumps(cert)
   cert_ciphertext = aes_gcm_encrypt(secrets["server_write_key"], secrets["server_write_iv"], cert_json)
   steps.append({
      "faza": "FAZA 2: Autentifikacija i razmjena ključeva",
      "korak": 7,
      "naziv": "Certificate",
      "od": "server",
      "do": "klijent",
      "kriptirano": True,
      "podaci": {
         "cert_info": cert,
         "ciphertext": cert_ciphertext
      },
      "objasnjenje":"Server šalje klijentu svoj certifikat (kriptiran sa AES-128-GCM). Certifikat dokazuje da je server vlasnik domenе example.com. Važno: U stvarnom TLS-u, certifikat je potpisao pouzdani CA. "
   })

   #KORAK 8: CertificateVerify (akcija: Server dokazuje da ima privatni ključ)
   # - Server izračuna SHA256 hash svega što je dosad proslijeđeno (ClientHello, ServerHello, sve do Certificate)
   # - Server potpiše hash sa svojim privatnim ključem
   # - DOKAZ: Samo vlasnik privatnog ključa može napraviti valjan potpis
   # - Klijent može provjeriti potpisom sa public_key iz certifikata
   # - Ova poruka je kriptirana sa server_write_key + server_write_iv

   transcript_hash = compute_transcript_hash([client_random, client_public, server_random, server_public, dummy_extensions, cert_json])
   server_finished_mac = compute_finished_mac(secrets["server_hs_traffic"], transcript_hash)
   cert_verify_ciphertext = aes_gcm_encrypt(secrets["server_write_key"], secrets["server_write_iv"], server_finished_mac)
   steps.append({
      "faza": "FAZA 2: Autentifikacija i razmjena ključeva",
      "korak": 8,
      "naziv": "CertificateVerify",
      "od": "server",
      "do": "klijent",
      "kriptirano": True,
      "podaci": {
         "transcript_hash": transcript_hash,
         "signature": server_finished_mac,
         "ciphertext": cert_verify_ciphertext
      },
      "objasnjenje":"Server dokazuje da ima privatni ključ tako što potpiše hash svih dosadašnjih poruka. Samo vlasnik privatnog ključa može napraviti valjanom potpis. Klijent provjerava potpisom pomoću server public_key iz certifikata!"
   })

   #zakljucak druge faze
   steps.append({
      "faza": "FAZA 2: Autentifikacija i razmjena ključeva",
      "korak": "9",
      "naziv": "Zaključak: Autentifikacija završena",
      "od": "analiza",
      "do": "analiza",
      "kriptirano": False,
      "podaci": {
         "postignuto": "Server je dokazao identitet sa certifikatom i potpisom privatnog ključa (EncryptedExtensions, Certificate, CertificateVerify).\nHandshake poruke su kriptirane i integrirane - server je autentificiran, a klijent je siguran da komunicira sa pravim serverom (ako je certifikat potpisao trusted CA)"
      },
      "objasnjenje": "Autentifikacija je završena. Server je dokazao svoj identitet, a sve poruke su kriptirane i integrirane. Bez provjere CA certifikata, moguć je MITM napad!"
   })

   # FAZA 3: SIGURNA KOMUNIKACIJA
   
   #KORAK 10: Finished - Server (akcija: Server potvrdjuje integritet cijelog handshakea)
   # - Server izračuna MAC (Message Authentication Code) - kao digitalni otisak svih poruka
   # - MAC je izračunat sa server_hs_traffic ključem
   # - Ako je bilo koji bit promijenjen u handshakeu, MAC neće biti valjan
   # - Ova poruka je kriptirana sa server_write_key + server_write_iv
   # VAŽNO: server_finished_mac je ista vrijednost iz CertificateVerify koraka, ali se šalje ponovno za integritet!
   server_finished_mac2 = compute_finished_mac(secrets["server_hs_traffic"], transcript_hash)
   server_finished_ciphertext = aes_gcm_encrypt(secrets["server_write_key"], secrets["server_write_iv"], server_finished_mac2)
   steps.append({
      "faza": "FAZA 3: Sigurna komunikacija",
      "korak": 10,
      "naziv": "Finished",
      "od": "server",
      "do": "klijent",
      "kriptirano": True,
      "podaci": {
         "mac": server_finished_mac2,
         "ciphertext": server_finished_ciphertext
      },
      "objasnjenje":"Server šalje Finished poruku - MAC od svih poruka iz handshakea. Ako je bilo koji bit promijenjen, MAC neće biti valjan. Ovo jamči integritet cijelog handshakea!"
   })

   #KORAK 11: Finished - Client (akcija: Klijent potvrdjuje integritet cijelog handshakea)
   # - Klijent izračuna MAC sa client_hs_traffic ključem (ali sa istim transcript_hash kao server)
   # - Ova poruka je kriptirana sa client_write_key + client_write_iv
   # - Sada su obje strane sporazumjele da je handshake procesuiran identično i sigurno

   client_finished_mac = compute_finished_mac(secrets["client_hs_traffic"], transcript_hash)
   client_finished_ciphertext = aes_gcm_encrypt(secrets["client_write_key"], secrets["client_write_iv"], client_finished_mac)
   steps.append({
      "faza": "FAZA 3: Sigurna komunikacija",
      "korak": 11,
      "naziv": "Finished",
      "od": "klijent",
      "do": "server",
      "kriptirano": True,
      "podaci": {
         "mac": client_finished_mac,
         "ciphertext": client_finished_ciphertext
      },
      "objasnjenje":"Klijent šalje Finished poruku sa client_hs_traffic ključem. Sada su obje strane potvrdile integritet i da su derivirale identične ključeve. TLS 1.3 handshake je završen!"
   })

   #KORAK 12: Derivacija Application Ključeva (događa se nakon Finished)
   # - Iz handshake_secret, deriviraj nove ključeve za aplikacijske podatke
   # - client_app_key, server_app_key (16 bajtova za AES-128)
   # - client_app_iv, server_app_iv (12 bajtova za GCM)
   # - Ove ključeve koristi se samo za aplikacijske podatke (HTTP zahtjeve)
   # - Handshake ključevi se više ne koriste

   app_secrets = derive_application_secrets(secrets["handshake_secret"])
   steps.append({
      "faza": "FAZA 3: Sigurna komunikacija",
      "korak": 12,
      "naziv": "Derivacija Application Ključeva",
      "od": "klijent/server",
      "do": "klijent/server",
      "kriptirano": False,
      "podaci": {
         "client_app_key": app_secrets["client_app_key"],
         "server_app_key": app_secrets["server_app_key"],
         "client_app_iv": app_secrets["client_app_iv"],
         "server_app_iv": app_secrets["server_app_iv"]
      },
      "objasnjenje":"Sada se handshake ključevi zamjenjuju sa application ključevima. Ovi ključevi se koriste za šifriranje svih budućih HTTP zahtjeva i odgovora. Komunikacija je sada potpuno sigurna!"
   })

   #KORAK 13: Application Data (akcija: Klijent šalje podatke sa aplikacionim ključevima)
   # - Klijent enkriptira HTTP zahtjev sa client_app_key + client_app_iv
   # - Server enkriptira HTTP odgovor sa server_app_key + server_app_iv
   # - Ovo je sigurna komunikacija - bez nje,  napadač ne može čitati/mijenjati podatke
   # - TLS handshake je u potpunosti završen, aplikacijski sloj može početi

   app_plaintext = "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0\r\n"
   app_ciphertext = aes_gcm_encrypt(app_secrets["client_app_key"], app_secrets["client_app_iv"], app_plaintext)
   steps.append({
      "faza": "FAZA 3: Sigurna komunikacija",
      "korak": 13,
      "naziv": "Application Data",
      "od": "klijent",
      "do": "server",
      "kriptirano": True,
      "podaci": {
         "plaintext": app_plaintext,
         "ciphertext": app_ciphertext
      },
      "objasnjenje":"Klijent šalje HTTP zahtjev kriptiran sa client_app_key. Server ga dekriptira sa client_app_key (jer može biti u istoj komunikaciji). Svi podaci su sada zaštićeni od promatranja i napada!"
   })

   # FAZA 3: SIGURNA KOMUNIKACIJA - ZAKLJUČAK
   
   steps.append({
      "faza": "FAZA 3: Sigurna komunikacija",
      "korak": "14",
      "naziv": "Zaključak: Sigurna komunikacija uspostavljena",
      "od": "analiza",
      "do": "analiza",
      "kriptirano": False,
      "podaci": { 
         "postignuto":"Klijent i server su razmijenili Finished poruke i derivirali aplikacijske ključeve (client_app_key, client_app_iv).\nSvi aplikacijski podaci su kriptirani sa AES-128-GCM - TLS 1.3 handshake je završen."
      },
      "objasnjenje":"Sigurna komunikacija je uspostavljena! Klijent i server mogu sigurno razmijeniti bilo koje osjetljive podatke zaštićene 128-bitnom enkripcijom. Napadač bez privatnih ključeva nije mogao dekriptirati."
   })

   # ZAKLJUČAK: TLS 1.3 Handshake Analiza
   
   steps.append({
      "faza": "ZAKLJUČAK",
      "korak": 14,
      "naziv": "ZAKLJUČAK TLS 1.3 Handshakea",
      "od": "analiza",
      "do": "analiza",
      "kriptirano": False,
      "podaci": { 
         "zaštita":"ECDH tajnost, certifikat autentifikacija, HMAC-SHA256 integritet, AES-128-GCM enkripcija.\nForward Secrecy i provjera certifikata od trusted CA čine TLS 1.3 otpornom na MITM napade"
      },
      "objasnjenje":"TLS 1.3 je napredni protokol koji kombinira više sigurnosnih mehanizama. Nema slabih mjesta ako je pravilno konfiguriran - MITM napad je moguć samo ako napadač ima mogućnost manipuliranja certifikatima (nisu mogući bez privatnog ključa CA-a)."
   })

   return steps

#funkcija koja simulira MITM napad na TLS 1.3 handshake, gdje napadač presreće i mijenja poruke između klijenta i servera
def run_mitm_attack():
   steps = []

   # MITM NAPAD - FAZA 1: USPOSTAVA VEZE I DOGOVOR PARAMETARA
   
   # KORAK 1: ClientHello (akcija: Klijent šalje, ali napadač presreće)
   # VAŽNO: Napadač je pozicioniran između klijenta i servera (može biti na wifi ruteru, DNS-u, itd.)
   # Klijent ne zna da ga netko sluša

   client_random = generate_random_bytes()
   client_private, client_public = generate_key_pair()
   steps.append({
      "faza": "FAZA 1: Uspostava veze i dogovor parametara - MITM Inicijalizacija",
      "korak": 1,
      "naziv": "ClientHello",
      "od": "klijent",
      "do": "napadac",
      "kriptirano": False,
      "podaci": {
         "client_random": client_random,
         "client_public": client_public,
         "cipher_suites": "TLS_AES_128_GCM_SHA256"
      },
      "objasnjenje":"Klijent počinje TLS handshake. Šalje svoju slučajnu vrijednost, svoj javni ECDHE ključ, ali napadač presreće poruku!"
   })

   #KORAK 2: MITM - Napadač Modifikuje ClientHello (akcija: Napadač šalje svoj javni ključ)
   # STRATEGIJA NAPADA:
   # 1. Napadač generira vlastiti par ključeva (mitm_private_to_server, mitm_public_to_server)
   # 2. Napadač šalje serveru ClientHello sa vlastitim javnim ključem umjesto klijentova
   # 3. Server ne zna razliku - za njega, "klijent" je zapravo napadač
   # 4. Rezultat: Server će derivirati ključeve sa napadačevim javnim ključem

   mitm_private_to_server, mitm_public_to_server = generate_key_pair()
   steps.append({
      "faza": "FAZA 1: Uspostava veze i dogovor parametara - MITM Inicijalizacija",
      "korak": 2,
      "naziv": "ClientHello - MITM Modifikacija",
      "od": "napadac",
      "do": "server",
      "kriptirano": False,
      "podaci": {
         "client_random": client_random,
         "client_public_original": client_public,
         "client_public_mitm": mitm_public_to_server,
         "promjena": "Napadač je zamijenio client_public sa vlastitim javnim ključem!",
         "cipher_suites": "TLS_AES_128_GCM_SHA256"
      },
      "objasnjenje":"Napadač presreće ClientHello i zamijeni klijentov javni ECDHE ključ sa vlastitim. Server sada misli da komunicira sa klijentom, ali zapravo komunicira sa napadačem!"
   })

   #KORAK 3: ServerHello (akcija: Server odgovara, ali opet napadač presreće)
   # Server generira svoj pair ključeva i pošalje ServerHello napadaču (misleći da šalje klijentu)
   # Napadač će vidjeti serverov public key

   server_random = generate_random_bytes()
   server_private, server_public = generate_key_pair()
   steps.append({
      "faza": "FAZA 1: Uspostava veze i dogovor parametara - MITM Inicijalizacija",
      "korak": 3,
      "naziv": "ServerHello",
      "od": "server",
      "do": "napadac",
      "kriptirano": False,
      "podaci": {
         "server_random": server_random,
         "server_public": server_public,
         "cipher_suite": "TLS_AES_128_GCM_SHA256"
      },
      "objasnjenje":"Server odgovara sa ServerHello (misleći da šalje klijentu, ali napadač presreće). Server je izabrao kriptografski algoritam."
   })

   #KORAK 4: MITM - Napadač Modifikuje ServerHello (akcija: Napadač šalje SVOJ javni ključ klijentu)
   # STRATEGIJA NAPADA - DRUGI SMJER:
   # 1. Napadač generira novi par ključeva (mitm_private_to_client, mitm_public_to_client)
   # 2. Napadač šalje klijentu ServerHello sa vlastitim javnim ključem umjesto serverova
   # 3. Klijent ne zna razliku - za njega, "server" je zapravo napadač
   # 4. Rezultat: Klijent će derivirati ključeve sa napadačevim javnim ključem (različitim od serverovog)

   mitm_private_to_client, mitm_public_to_client = generate_key_pair()
   steps.append({
      "faza": "FAZA 1: Uspostava veze i dogovor parametara - MITM Inicijalizacija",
      "korak": 4,
      "naziv": "ServerHello - MITM Modifikacija",
      "od": "napadac",
      "do": "klijent",
      "kriptirano": False,
      "podaci": {
         "server_random": server_random,
         "server_public_original": server_public,
         "server_public_mitm": mitm_public_to_client,
         "promjena": "Napadač je zamijenio server_public sa vlastitim javnim ključem!",
         "cipher_suite": "TLS_AES_128_GCM_SHA256"
      },
      "objasnjenje":"Napadač presreće ServerHello i zamijeni serverov javni ECDHE ključ sa vlastitim. Klijent sada misli da komunicira sa serverom, ali zapravo komunicira sa napadačem!"
   })

   # MITM NAPAD - FAZA 2: KEY EXCHANGE - DVIJE ODVOJENE VEZE
   
   #KORAK 5a: Napadač Izračuna Dva Različita Shared Secreta
   # KLJUČNA POANTA MITM NAPADA:
   # 
   # Klijent izračuna:   shared_secret_client = ECDH(client_private, mitm_public_to_client)
   #                     → Ključevi su derivirani sa napadačevim ključevima
   # 
   # Server izračuna:    shared_secret_server = ECDH(server_private, mitm_public_to_server)
   #                     → Ključevi su derivirani sa napadačevim ključevima
   # 
   # Napadač izračuna OBA:
   # - shared_secret_client = ECDH(mitm_private_to_client, client_public)
   # - shared_secret_server = ECDH(mitm_private_to_server, server_public)
   # 
   # REZULTAT: Napadač ima dvije različite veze sa različitim ključevima:
   # - Veza sa klijentom: Uses shared_secret_client
   # - Veza sa serverom: Uses shared_secret_server
   # 
   # Oba side-a misli da komunicira sa drugom stranom, ali zapravo komunicira sa napadačem!

   shared_secret_client = compute_shared_secret(client_private, mitm_public_to_client)
   shared_secret_server = compute_shared_secret(mitm_private_to_server, server_public)
   secrets_client = derive_handshake_secrets(shared_secret_client)
   secrets_server = derive_handshake_secrets(shared_secret_server)
   
   steps.append({
      "faza": "FAZA 1: Uspostava veze i dogovor parametara - Presretanje",
      "korak": 5,
      "naziv": "MITM ECDH - Derivacija Dva Shared Secreta",
      "od": "napadac",
      "do": "napadac",
      "kriptirano": False,
      "podaci": {
         "shared_secret_client": shared_secret_client,
         "shared_secret_server": shared_secret_server,
         "key_client": secrets_client["client_write_key"],
         "key_server": secrets_server["server_write_key"],
         "MITM_moć": "Napadač ima dvije različite veze - jednu sa klijentom, jednu sa serverom!"
      },
      "objasnjenje":"Ključna poanta: Napadač sada ima dva različita shared secreta i može derivirati ključeve za obje veze. Klijent i server se međusobno ne vide - vide samo napadača! Bez EncryptedExtensions i Certificatea, MITM bi bio gotov."
   })

   # MITM NAPAD - FAZA 3: SERVER AUTHENTICATION (gdje se MITM RO pokušava)
   
   #KORAK 6: EncryptedExtensions (akcija: Server šalje, napadač presreće i re-šalje)
   # Server šalje sa server_write_key
   # Napadač dekriptira sa server_write_key (jer je dio veze sa serverom)
   # Napadač re-enkriptira sa client_write_key (za klijentovu vezu)
   
   dummy_extensions = "SNI: example.com, Supported Versions: TLS 1.3, Key Share: X25519"
   extensions_ciphertext_server = aes_gcm_encrypt(secrets_server["server_write_key"], secrets_server["server_write_iv"], dummy_extensions)
   extensions_decrypted = aes_gcm_decrypt(secrets_server["server_write_key"], secrets_server["server_write_iv"], extensions_ciphertext_server)
   extensions_ciphertext_client = aes_gcm_encrypt(secrets_client["server_write_key"], secrets_client["server_write_iv"], extensions_decrypted)
   
   steps.append({
      "faza": "FAZA 2: Autentifikacija i razmjena ključeva - MITM Lažna Autentifikacija",
      "korak": 6,
      "naziv": "EncryptedExtensions",
      "od": "server",
      "do": "napadac",
      "kriptirano": True,
      "podaci": {
         "plaintext": dummy_extensions,
         "ciphertext_server": extensions_ciphertext_server,
         "napadac_dekriptovano": extensions_decrypted,
         "ciphertext_client": extensions_ciphertext_client
      },
      "objasnjenje":"Server šalje EncryptedExtensions sa server_write_key. Napadač presreće, dekriptira sa server_write_key, pa re-enkriptira sa client_write_key i šalje klijentu. Klijent dekriptira sa client_write_key i nije sumnjičav!"
   })

   #KORAK 7: Certificate (akcija: Server šalje lažan certifikat sa napadačevim ključem)
   # KRITIČNA FAZA MITM NAPADA:
   # 1. Server šalje legitimni certifikat za example.com (sa serverovim public_key)
   # 2. Napadač dekriptira sa server_write_key
   # 3. Napadač mijenja public_key u certifikatu na vlastiti javni ključ
   # 4. Napadač re-enkriptira lažni certifikat sa client_write_key
   # 5. Klijent dekriptira i prima lažni certifikat (misli da je od servera!)
   # 6. Klijent nije provjerio potpis CA (ili CA NIJE u trusted store) - klijent PRIHVAĆA lažni certifikat

   cert = {
      "subject": "CN=example.com",
      "issuer": "CN=Example CA",
      "valid_from": "2026-01-01",
      "valid_to": "2028-01-01",
      "public_key": server_public
   }
   cert_json = json.dumps(cert)
   cert_ciphertext_server = aes_gcm_encrypt(secrets_server["server_write_key"], secrets_server["server_write_iv"], cert_json)
   
   # Napadač dekriptira certifikat
   cert_decrypted = aes_gcm_decrypt(secrets_server["server_write_key"], secrets_server["server_write_iv"], cert_ciphertext_server)
   
   # Napadač MIJENJA certifikat - zamijeni serverov public_key sa napadačevim!
   fake_cert = cert.copy()
   fake_cert["public_key"] = mitm_public_to_client
   fake_cert["upozorenje"] = "lažni CERTIFIKAT - napadač je promijenio public_key!"
   fake_cert_json = json.dumps(fake_cert)
   fake_cert_ciphertext_client = aes_gcm_encrypt(secrets_client["server_write_key"], secrets_client["server_write_iv"], fake_cert_json)
   
   steps.append({
      "faza": "FAZA 2: Autentifikacija i razmjena ključeva - MITM Lažna Autentifikacija",
      "korak": 7,
      "naziv": "Certificate - MITM Zamjena",
      "od": "server",
      "do": "napadac",
      "kriptirano": True,
      "podaci": {
         "cert_original": cert,
         "ciphertext_server": cert_ciphertext_server,
         "napadac_dekriptirao": cert_decrypted,
         "cert_mitm": fake_cert,
         "ciphertext_client": fake_cert_ciphertext_client
      },
      "objasnjenje":"Kritična faza napada: Server šalje legitimni certifikat. Napadač dekriptira, zamijeni public_key sa vlastitim ključem, re-enkriptira i šalje klijentu. Klijent prihvaća lažni certifikat jer nije provjerio CA potpis!"
   })

   #KORAK 8: CertificateVerify (akcija: Napadač pravi novi potpis sa vlastitim privatnim ključem)
   # Napadač više ne može prosljeđivati serverov potpis jer je promijenio certifikat
   # Umjesto toga, napadač pravi novi potpis sa vlastitim privatnim ključem

   transcript_hash_mitm = compute_transcript_hash([client_random, client_public, server_random, mitm_public_to_client, dummy_extensions, fake_cert_json])
   
   # Napadač koristi vlastiti privatni ključ za potpis
   napadac_finished_mac = compute_finished_mac(secrets_client["server_hs_traffic"], transcript_hash_mitm)
   napadac_cert_verify_ciphertext = aes_gcm_encrypt(secrets_client["server_write_key"], secrets_client["server_write_iv"], napadac_finished_mac)
   
   steps.append({
      "faza": "FAZA 2: Autentifikacija i razmjena ključeva - MITM Lažna Autentifikacija",
      "korak": 8,
      "naziv": "CertificateVerify - MITM Potpis",
      "od": "napadac",
      "do": "klijent",
      "kriptirano": True,
      "podaci": {
         "transcript_hash": transcript_hash_mitm,
         "signature": napadac_finished_mac,
         "ciphertext": napadac_cert_verify_ciphertext
      },
      "objasnjenje":"Napadač kreira novi potpis sa vlastitim privatnim ključem. Klijent provjeri potpisom sa mitm_public_to_client (iz lažnog certifikata) - i potis je valjan! Klijent je sad siguran da komunicira sa pravim serverom, ali zapravo komunicira sa napadačem."
   })

   #KORAK 9: Finished (akcija: Napadač šalje klijentu Finished sa vlastitim ključem)
   
   napadac_finished_ciphertext = aes_gcm_encrypt(secrets_client["server_write_key"], secrets_client["server_write_iv"], napadac_finished_mac)
   
   steps.append({
      "faza": "FAZA 2: Autentifikacija i razmjena ključeva - MITM Lažna Autentifikacija",
      "korak": 9,
      "naziv": "Finished",
      "od": "napadac",
      "do": "klijent",
      "kriptirano": True,
      "podaci": {
         "mac": napadac_finished_mac,
         "ciphertext": napadac_finished_ciphertext
      },
      "objasnjenje":"Napadač šalje klijentu Finished sa client_write_key. Klijent misli da je handshake gotov i da komunicira sa pravim serverom. TLS handshake sa napadačem je završen - MITM je uspio!"
   })

   #KORAK 10: Napadač čita osjetljive podatke (akcija: Klijent šalje podatke, napadač dekriptira)
   # Sada je MITM napad gotov - klijent i server su "sigurno" povezani... ali sa napadačem!
   # Klijent šalje lozinke, brojeve kartica, itd. - sve kriptovane sa client_write_key
   # Napadač IMA client_write_key - može dekriptirati sve podatke!

   sensitive_plaintext = "PIN: 1234, Brojac kartice: 1234-5678-9012-3456"
   sensitive_ciphertext = aes_gcm_encrypt(secrets_client["client_write_key"], secrets_client["client_write_iv"], sensitive_plaintext)
   
   # Napadač dekriptira
   intercepted_plaintext = aes_gcm_decrypt(secrets_client["client_write_key"], secrets_client["client_write_iv"], sensitive_ciphertext)
   
   steps.append({
      "faza": "FAZA 3: Sigurna komunikacija - MITM Presretanje",
      "korak": 10,
      "naziv": "Application Data - osjetljivi podaci presretnuti",
      "od": "klijent",
      "do": "napadac",
      "kriptirano": True,
      "podaci": {
         "plaintext": sensitive_plaintext,
         "ciphertext": sensitive_ciphertext,
         "presretnuti_plaintext": intercepted_plaintext
      },
      "objasnjenje":"Kritični problem: Klijent šalje osjetljive podatke misleći da su šifrirani sa serverom, ali napadač ima client_write_key i može čitati sve. MITM napad je potpuno uspio!"
   })

   #zajednički zaključak MITM napada i obrana od njega
   steps.append({
      "faza": "ZAKLJUČAK",
      "korak": 11,
      "naziv": "ZAKLJUČAK: Obrana od MITM Napada",
      "od": "analiza",
      "do": "analiza",
      "kriptirano": False,
      "podaci": {
         "problem": "Napadač je presijecao sve poruke i zamijenio javne ključeve sa vlastitim.\nNapadač je lažirao certifikat - klijent ga je prihvatio bez CA provjere i čitao sve osjetljive podatke",
         "obrade": "Provjera CA potpisa certifikata, Certificate Chain validation, HSTS, Certificate Pinning.\nWarnings od preglednika, CRL/OCSP provjere - napadač ne može potpisati bez CA privatnog ključa",
         "rezultat": "Ako je klijent pravilno provjerio certifikat, MITM bi bio otkrivena.\nTLS 1.3 je sigurna od MITM napada uz provjeru certifikata od trusted CA"
      },
      "objasnjenje":"Lekcija:Komunikacija preko TLS 1.3 je sigurna za sve napade ako je pravilno konfigurirana. Jedina slaba točka je provjera certifikata. Ako klijent/preglednik provjeri CA potpis, MITM je nemoguć jer napadač ne može potpisati certifikat bez CA privatnog ključa! Uvijek provjerite upozorenja preglednika!"
   })

   return steps
