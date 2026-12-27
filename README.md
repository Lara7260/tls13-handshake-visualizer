# TLS 1.3 Handshake Visualizer

An interactive web app that shows the TLS 1.3 handshake step by step, and what happens when an attacker gets in the middle and the client does not check the certificate.

I built it for my bachelor's thesis at the University of Zagreb, Faculty of Electrical Engineering and Computing (FER), in 2026. It is meant for students learning network security. The interface is in Croatian.

![TLS 1.3 handshake](docs/handshake.gif)

## What it shows

**TLS handshake**, between a client and a server:

1. **Connection setup:** ClientHello, ServerHello, X25519 key exchange and HKDF key derivation
2. **Authentication:** EncryptedExtensions, Certificate and CertificateVerify
3. **Secure communication:** Finished messages, application keys and encrypted application data

**Man-in-the-middle attack**, with an attacker between the client and the server:

1. The attacker replaces the public keys in both Hello messages and gets a separate shared secret with each side
2. The attacker swaps the server's certificate for a fake one, and the client accepts it without checking the CA signature
3. The attacker reads the data that the client believes is protected

![Man-in-the-middle attack](docs/mitm.gif)

Each step shows the direction of the message, a short explanation and the values used, such as keys, random numbers and ciphertext. The keys are generated again on every run.

## How to run

You need Python 3.

```bash
pip install -r requirements.txt
python app.py
```

Then open http://localhost:5000. Run it only on your own computer, because the server starts in Flask debug mode.

## How it works

| Part | Technology |
| --- | --- |
| Backend | Python, Flask |
| Cryptography | `cryptography` library: X25519, HKDF, AES-128-GCM, HMAC-SHA256 |
| Frontend | HTML, CSS, JavaScript |

`tls_simulation.py` runs each simulation and returns the list of steps. `app.py` serves them through two endpoints, `/api/tls-handshake` and `/api/mitm-attack`, and the frontend displays them one by one.

## Simplifications

This is a teaching tool, not a TLS implementation. Do not use this code to protect real data. The main differences from real TLS 1.3 ([RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446)):

- Client, attacker and server run in one program, and no messages are sent over a network
- The certificate is a simple example, not a real X.509 certificate signed by a CA
- CertificateVerify uses an HMAC instead of a digital signature
- The same AES-GCM nonce is used for several messages. Real TLS uses a new nonce for every record, because reusing one breaks the encryption
- Traffic secrets are derived without the transcript hash

## What I learned

Encryption alone does not stop a man-in-the-middle attack. If the client does not verify who it is talking to, it can set up a perfectly encrypted connection with the attacker.
