📂 Project layout
crpyto_stegano/
├─ gui_app.py
├─ secure_mail_lib.py
├─ stego_sign_lib.py
├─ requirements.txt
└─ README.md

# crypto_stegano

A simple GUI for:
1) Email-safe "secure letters" (AES-256-GCM, PBKDF2) as ASCII-armored blocks.
2) Steganography: hide an encrypted signature or an encrypted letter inside a PNG.

## Install
python -m venv venv
Activate the venv (Windows: venv\Scripts\activate, macOS/Linux: source venv/bin/activate)
pip install -r requirements.txt

## Run
python gui_app.py

## Secure Mail (tab 1)
- Fill Subject/From/To/Password and the letter body.
- Click "Encrypt → Armor" to get an email-safe block. Save.
- To decrypt, load an armored block + password, then "Decrypt → Plaintext".

## Steganography (tab 2)
- Embed Signature:
  Choose a *cover PNG* and a *target file* (e.g., exam.pdf). Enter password. Output a new PNG.
  Later, use "Verify Signature" with the same PNG, file, and password.
- Embed Letter:
  Choose a *cover PNG* and enter your letter text (or load from file). Enter password. Output PNG.
  Later, "Extract Letter" with the stego PNG + password to recover the original text.

### Notes
- Use PNG, not JPEG (JPEG recompression destroys LSB data).
- Capacity ≈ width × height × 3 bits, minus a little overhead.
- Use strong passwords; share them out of band.


