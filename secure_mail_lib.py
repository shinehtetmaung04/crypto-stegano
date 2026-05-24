# AES-GCM secure mail: ASCII-armored encrypt/decrypt
import base64, json, os, sys, textwrap, datetime
from typing import Optional, Tuple
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes

PBKDF2_ROUNDS = 200_000
KEY_LEN = 32  # AES-256
NONCE_LEN = 12
SALT_LEN = 16

def _kdf(password: str, salt: bytes) -> bytes:
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=KEY_LEN,
                      salt=salt, iterations=PBKDF2_ROUNDS).derive(password.encode())

def encrypt_armored(plaintext: bytes, password: str,
                    subject: str = "", sender: str = "", to: str = "",
                    date_utc: Optional[str] = None) -> str:
    if date_utc is None:
        date_utc = datetime.datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ')
    aad = json.dumps({"subject": subject, "from": sender, "to": to}).encode()

    salt = os.urandom(SALT_LEN)
    key = _kdf(password, salt)
    nonce = os.urandom(NONCE_LEN)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)

    header = [
        "-----BEGIN SECURE MAIL-----",
        f"Subject: {subject}",
        f"From: {sender}",
        f"To: {to}",
        f"Date: {date_utc}",
        "Alg: AES-256-GCM",
        "KDF: PBKDF2-HMAC-SHA256",
        f"Salt: {base64.b64encode(salt).decode()}",
        f"Nonce: {base64.b64encode(nonce).decode()}",
        ""
    ]
    body = base64.b64encode(ct).decode()
    armored = "\n".join(header) + "\n" + "\n".join(textwrap.wrap(body, 76)) + "\n-----END SECURE MAIL-----\n"
    return armored

def decrypt_armored(armored: str, password: str) -> Tuple[bytes, dict]:
    lines = [l.strip() for l in armored.strip().splitlines()]
    if not (lines and lines[0].startswith("-----BEGIN SECURE MAIL-----") and lines[-1].startswith("-----END SECURE MAIL-----")):
        raise ValueError("Not a SECURE MAIL block")

    meta = {}
    b64_salt = b64_nonce = None
    body_lines = []
    in_body = False
    for ln in lines[1:-1]:
        if not in_body:
            if ln == "":
                in_body = True
                continue
            k, v = [s.strip() for s in ln.split(":", 1)]
            meta[k.lower()] = v
            if k.lower() == "salt": b64_salt = v
            if k.lower() == "nonce": b64_nonce = v
        else:
            body_lines.append(ln)

    if not (b64_salt and b64_nonce):
        raise ValueError("Missing salt or nonce")
    salt = base64.b64decode(b64_salt)
    nonce = base64.b64decode(b64_nonce)
    ct = base64.b64decode("".join(body_lines))

    aad = json.dumps({"subject": meta.get("subject",""),
                      "from": meta.get("from",""),
                      "to": meta.get("to","")}).encode()
    key = _kdf(password, salt)
    pt = AESGCM(key).decrypt(nonce, ct, aad)
    return pt, meta

