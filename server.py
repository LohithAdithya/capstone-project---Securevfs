"""
SecureFS v2 — Python Backend
FastAPI server that mirrors the browser-side AES-256-GCM crypto.

Usage:
    pip install fastapi uvicorn python-multipart cryptography
    python server.py            # HTTPS on port 8443 (needs certs)
    python server.py --http     # HTTP on port 8443 (demo / localhost)
    python server.py --port 9000 --http
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import sys
import time
from datetime import datetime, timezone

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from fastapi import FastAPI, File, Form, Header, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response

# ── Constants (must match frontend) ────────────────────────────────────────
SALT_LEN   = 16   # bytes
IV_LEN     = 12   # bytes
ITERATIONS = 100_000
KEY_LEN    = 32   # bytes (256-bit)
TAG_LEN    = 16   # GCM auth tag bytes (128-bit)

VERSION = "2.0.0"

# ── App ─────────────────────────────────────────────────────────────────────
app = FastAPI(title="SecureFS v2 Backend", version=VERSION)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],          # tighten for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── In-memory audit log (mirrors blockchain concept on server side) ─────────
audit_log: list[dict] = []

def log_event(action: str, username: str, filename: str, status: str):
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "user": username,
        "file": filename,
        "status": status,
    }
    audit_log.append(entry)
    print(f"[{entry['timestamp']}] {action} | user={username} | file={filename} | {status}")
    return entry


# ── Crypto helpers ─────────────────────────────────────────────────────────

def derive_session_key(password_hash: bytes) -> bytes:
    """
    Mirrors JS:  sha256(passwordHash + 'SESSION')
    The frontend sends X-Session-Token as the hex session key.
    We reconstruct the file key from it via PBKDF2 + the file's embedded salt,
    matching exactly what the browser does.
    """
    data = password_hash + b"SESSION"
    return hashlib.sha256(data).digest()


def derive_file_key(session_key: bytes, salt: bytes) -> bytes:
    """
    Mirrors JS:  deriveFileKey(sessionKey, salt)
    PBKDF2-SHA256, 100 000 iterations, 32-byte output.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LEN,
        salt=salt,
        iterations=ITERATIONS,
    )
    return kdf.derive(session_key)


def build_aad(username: str, employee_id: str) -> bytes:
    """Mirrors JS:  new TextEncoder().encode(`${username}|${employeeId}`)"""
    return f"{username}|{employee_id}".encode("utf-8")


def encrypt_bytes(plaintext: bytes, session_key_hex: str,
                  username: str, employee_id: str) -> bytes:
    """
    Encrypt using AES-256-GCM with a fresh random salt + IV.
    Output layout (same as browser):
        [16 bytes salt][12 bytes IV][ciphertext + 16-byte GCM tag]
    """
    session_key = bytes.fromhex(session_key_hex)
    salt = os.urandom(SALT_LEN)
    iv   = os.urandom(IV_LEN)
    key  = derive_file_key(session_key, salt)
    aad  = build_aad(username, employee_id)

    aesgcm = AESGCM(key)
    # cryptography library appends the 16-byte tag automatically
    ciphertext_with_tag = aesgcm.encrypt(iv, plaintext, aad)

    return salt + iv + ciphertext_with_tag


def decrypt_bytes(blob: bytes, session_key_hex: str,
                  username: str, employee_id: str) -> bytes:
    """
    Decrypt a blob produced by encrypt_bytes (or the browser).
    Raises ValueError if authentication fails (tampered / wrong identity).
    """
    if len(blob) < SALT_LEN + IV_LEN + TAG_LEN:
        raise ValueError("File too short — not a valid .enc file")

    session_key = bytes.fromhex(session_key_hex)
    salt            = blob[:SALT_LEN]
    iv              = blob[SALT_LEN:SALT_LEN + IV_LEN]
    ciphertext_tag  = blob[SALT_LEN + IV_LEN:]

    key = derive_file_key(session_key, salt)
    aad = build_aad(username, employee_id)

    aesgcm = AESGCM(key)
    # Will raise cryptography.exceptions.InvalidTag if auth fails
    return aesgcm.decrypt(iv, ciphertext_tag, aad)


# ── Routes ──────────────────────────────────────────────────────────────────

@app.get("/ping")
async def ping():
    return {
        "status": "ok",
        "version": VERSION,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "uptime_events": len(audit_log),
    }


@app.post("/encrypt")
async def encrypt_file(
    file: UploadFile = File(...),
    username: str    = Form(...),
    employee_id: str = Form(...),
    x_session_token: str = Header(..., alias="X-Session-Token"),
):
    plaintext = await file.read()
    original_name = file.filename or "file"

    try:
        encrypted = encrypt_bytes(plaintext, x_session_token, username, employee_id)
    except Exception as e:
        log_event("ENCRYPT", username, original_name, "FAILED")
        raise HTTPException(status_code=400, detail=f"Encryption error: {e}")

    log_event("ENCRYPT", username, original_name, "OK")
    out_name = original_name + ".enc"
    return Response(
        content=encrypted,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{out_name}"'},
    )


@app.post("/decrypt")
async def decrypt_file(
    file: UploadFile = File(...),
    username: str    = Form(...),
    employee_id: str = Form(...),
    x_session_token: str = Header(..., alias="X-Session-Token"),
):
    blob = await file.read()
    enc_name = file.filename or "file.enc"
    out_name = enc_name.removesuffix(".enc") or "decrypted.bin"

    try:
        plaintext = decrypt_bytes(blob, x_session_token, username, employee_id)
    except Exception as e:
        log_event("DECRYPT", username, enc_name, "FAILED")
        raise HTTPException(status_code=400, detail=f"Decryption failed — tampered file, wrong identity, or wrong session key. ({e})")

    log_event("DECRYPT", username, enc_name, "OK")
    return Response(
        content=plaintext,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{out_name}"'},
    )


@app.post("/verify")
async def verify_file(
    file: UploadFile = File(...),
    username: str    = Form(...),
    employee_id: str = Form(...),
    x_session_token: str = Header(..., alias="X-Session-Token"),
):
    blob = await file.read()
    enc_name = file.filename or "file.enc"

    try:
        decrypt_bytes(blob, x_session_token, username, employee_id)
        valid = True
    except Exception:
        valid = False

    status = "ok" if valid else "fail"
    log_event("VERIFY", username, enc_name, "PASSED" if valid else "FAILED")

    return {
        "valid": valid,
        "status": status,
        "file": enc_name,
        "user": username,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/audit")
async def get_audit_log():
    """Returns server-side audit log (all events since startup)."""
    return {"events": audit_log, "count": len(audit_log)}


# ── Entry point ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import uvicorn

    parser = argparse.ArgumentParser(description="SecureFS v2 Backend")
    parser.add_argument("--http",   action="store_true", help="Run plain HTTP (no TLS)")
    parser.add_argument("--port",   type=int, default=8443, help="Port (default 8443)")
    parser.add_argument("--host",   default="0.0.0.0", help="Host (default 0.0.0.0)")
    parser.add_argument("--reload", action="store_true", help="Auto-reload on file changes")
    args = parser.parse_args()

    ssl_kwargs = {}
    if not args.http:
        cert = "cert.pem"
        key  = "key.pem"
        if not (os.path.exists(cert) and os.path.exists(key)):
            print("⚠  cert.pem / key.pem not found — falling back to HTTP.")
            print("   Generate self-signed certs with:")
            print("   openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem -days 365 -nodes -subj '/CN=localhost'")
        else:
            ssl_kwargs = {"ssl_certfile": cert, "ssl_keyfile": key}

    scheme = "http" if (args.http or not ssl_kwargs) else "https"
    print(f"\n🛡  SecureFS v2 Backend  —  {scheme}://{args.host}:{args.port}")
    print(f"   Ping:    {scheme}://localhost:{args.port}/ping")
    print(f"   Audit:   {scheme}://localhost:{args.port}/audit")
    print(f"   Docs:    {scheme}://localhost:{args.port}/docs\n")

    uvicorn.run(
        "server:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
        **ssl_kwargs,
    )
