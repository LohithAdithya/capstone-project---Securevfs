# SecureFS v2 — Backend Setup

## Quick Start

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Run the server

**HTTP mode** (easiest for local demo):
```bash
python server.py --http
```

**HTTPS mode** (generate self-signed cert first):
```bash
# Generate cert (one-time)
openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem \
    -days 365 -nodes -subj '/CN=localhost'

# Run
python server.py
```

**Custom port:**
```bash
python server.py --http --port 9000
```

### 3. Connect the frontend

1. Open `securefs_v2.html` in your browser
2. Log in → go to **Settings**
3. Set Backend URL to `http://localhost:8443` and click **Ping**
4. Switch to **Server Mode**
5. Encrypt / Decrypt now routes through Python 🎉

---

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/ping` | Health check — confirms server is alive |
| POST | `/encrypt` | Encrypts uploaded file with AES-256-GCM |
| POST | `/decrypt` | Decrypts a `.enc` file |
| POST | `/verify` | Verifies integrity without writing output |
| GET | `/audit` | Server-side audit log (all events since startup) |
| GET | `/docs` | Auto-generated Swagger UI |

---

## Crypto Details

The backend uses **identical parameters** to the browser frontend:

| Parameter | Value |
|-----------|-------|
| Cipher | AES-256-GCM (AEAD) |
| Key derivation | PBKDF2-SHA256, 100,000 iterations |
| Salt | 16 bytes random per file |
| IV | 12 bytes random per file |
| GCM tag | 128-bit (appended to ciphertext) |
| AAD | `username\|employeeId` (identity binding) |

**File format (binary layout):**
```
[16 bytes: PBKDF2 salt][12 bytes: GCM IV][N bytes: ciphertext + 16-byte GCM tag]
```

Files encrypted in Browser mode can be decrypted in Server mode and vice versa — they share the same format.

---

## Security Notes

- The **session key** (`X-Session-Token` header) is derived from the user's password in the browser and sent with each request. It is never stored server-side.
- The **AAD** (Additional Authenticated Data) cryptographically binds the ciphertext to `username|employeeId` — decryption fails for any other identity.
- For production, always use HTTPS and restrict `allow_origins` in the CORS middleware.
