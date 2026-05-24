# Steganography: embed/extract encrypted signature or text in PNG
import os, struct, hmac, hashlib
from typing import Tuple
from PIL import Image
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

PBKDF2_ROUNDS = 200_000
KEY_LEN = 32
NONCE_LEN = 12
SALT_LEN = 16

def _kdf(password: str, salt: bytes) -> bytes:
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=KEY_LEN,
                      salt=salt, iterations=PBKDF2_ROUNDS).derive(password.encode())

def _aesgcm_encrypt(data: bytes, password: str) -> Tuple[bytes, bytes, bytes]:
    salt = os.urandom(SALT_LEN)
    key = _kdf(password, salt)
    nonce = os.urandom(NONCE_LEN)
    ct = AESGCM(key).encrypt(nonce, data, None)
    return salt, nonce, ct

def _aesgcm_decrypt(salt: bytes, nonce: bytes, ct: bytes, password: str) -> bytes:
    key = _kdf(password, salt)
    return AESGCM(key).decrypt(nonce, ct, None)

def _lsb_embed(img: Image.Image, payload: bytes) -> Image.Image:
    blob = struct.pack(">I", len(payload)) + payload
    bits = ''.join(f'{b:08b}' for b in blob)
    w, h = img.size
    cap = w * h * 3
    if len(bits) > cap:
        raise ValueError(f"Payload too large for image capacity ({len(bits)} bits > {cap} bits). Use a larger PNG.")
    out = img.copy().convert("RGB")
    idx = 0
    for y in range(h):
        for x in range(w):
            r, g, b = out.getpixel((x, y))
            if idx < len(bits): r = (r & ~1) | int(bits[idx]); idx += 1
            if idx < len(bits): g = (g & ~1) | int(bits[idx]); idx += 1
            if idx < len(bits): b = (b & ~1) | int(bits[idx]); idx += 1
            out.putpixel((x, y), (r, g, b))
            if idx >= len(bits): return out
    return out

def _lsb_extract(img: Image.Image) -> bytes:
    w, h = img.size
    bits = []
    for y in range(h):
        for x in range(w):
            r, g, b = img.getpixel((x, y))
            bits.extend([str(r & 1), str(g & 1), str(b & 1)])
    bitstr = ''.join(bits)
    if len(bitstr) < 32:
        raise ValueError("Image does not contain payload")
    length = int(bitstr[:32], 2)
    need = 32 + length * 8
    if len(bitstr) < need:
        raise ValueError("Truncated payload in image")
    payload_bits = bitstr[32:need]
    return bytes(int(payload_bits[i:i+8], 2) for i in range(0, len(payload_bits), 8))

def embed_signature(cover_png_path: str, target_file_path: str, password: str, output_png_path: str):
    salt_hmac = os.urandom(SALT_LEN)
    hmac_key = _kdf(password, salt_hmac)  # reuse KDF output as HMAC key
    with open(target_file_path, "rb") as f:
        sig = hmac.new(hmac_key, f.read(), hashlib.sha256).digest()
    package = b"HMAC256|" + salt_hmac + b"|" + sig
    salt, nonce, ct = _aesgcm_encrypt(package, password)
    envelope = b"SG1" + salt + nonce + ct
    img = Image.open(cover_png_path).convert("RGB")
    stego = _lsb_embed(img, envelope)
    stego.save(output_png_path, format="PNG")

def verify_signature(stego_png_path: str, target_file_path: str, password: str) -> bool:
    img = Image.open(stego_png_path).convert("RGB")
    env = _lsb_extract(img)
    if not env.startswith(b"SG1"):
        raise ValueError("No stego signature found")
    salt = env[3:3+SALT_LEN]
    nonce = env[3+SALT_LEN:3+SALT_LEN+NONCE_LEN]
    ct = env[3+SALT_LEN+NONCE_LEN:]
    package = _aesgcm_decrypt(salt, nonce, ct, password)
    if not package.startswith(b"HMAC256|"):
        raise ValueError("Invalid stego package")
    _, salt_hmac, sig = package.split(b"|", 2)
    hmac_key = _kdf(password, salt_hmac)
    with open(target_file_path, "rb") as f:
        calc = hmac.new(hmac_key, f.read(), hashlib.sha256).digest()
    return hmac.compare_digest(sig, calc)

def embed_text(cover_png_path: str, letter_bytes: bytes, password: str, output_png_path: str):
    salt, nonce, ct = _aesgcm_encrypt(letter_bytes, password)
    envelope = b"ST1" + salt + nonce + ct
    img = Image.open(cover_png_path).convert("RGB")
    stego = _lsb_embed(img, envelope)
    stego.save(output_png_path, format="PNG")

def extract_text(stego_png_path: str, password: str) -> bytes:
    img = Image.open(stego_png_path).convert("RGB")
    env = _lsb_extract(img)
    if not env.startswith(b"ST1"):
        raise ValueError("No stego text found")
    salt = env[3:3+SALT_LEN]
    nonce = env[3+SALT_LEN:3+SALT_LEN+NONCE_LEN]
    ct = env[3+SALT_LEN+NONCE_LEN:]
    return _aesgcm_decrypt(salt, nonce, ct, password)

