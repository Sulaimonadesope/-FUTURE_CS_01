# app.py
import os
import sqlite3
import uuid
from datetime import datetime
from flask import Flask, request, jsonify, send_file, abort
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from io import BytesIO

# Config
STORAGE_DIR = os.getenv("STORAGE_DIR", "./storage")
DB_PATH = os.getenv("DB_PATH", "./files.db")
KEY = os.getenv("FILE_KEY")  # must be 32 bytes (base64 or raw); here we expect raw bytes hex or base64 in prod.
MAX_FILE_SIZE = 50 * 1024 * 1024  # 50 MB limit

if not KEY:
    raise RuntimeError("Set FILE_KEY env var (32 bytes) before running")

# If FILE_KEY provided as hex string, convert. If raw bytes, set suitably.
# Example set in shell: export FILE_KEY=$(python -c "import os,binascii; print(binascii.hexlify(os.urandom(32)).decode())")
import binascii
try:
    # try hex
    key_bytes = binascii.unhexlify(KEY)
    if len(key_bytes) != 32:
        raise ValueError
except Exception:
    # fallback: treat as raw ascii/base64 - try base64 decode
    import base64
    try:
        key_bytes = base64.b64decode(KEY)
        if len(key_bytes) != 32:
            raise ValueError
    except Exception:
        raise RuntimeError("FILE_KEY must be 32 bytes (hex or base64-encoded).")

app = Flask(__name__)

os.makedirs(STORAGE_DIR, exist_ok=True)

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS files (
            id TEXT PRIMARY KEY,
            original_name TEXT,
            stored_name TEXT,
            content_type TEXT,
            size INTEGER,
            uploaded_at TEXT
        )
    ''')
    conn.commit()
    conn.close()

init_db()

def encrypt_bytes(data: bytes) -> bytes:
    cipher = AES.new(key_bytes, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    # store: nonce(16) + tag(16) + ciphertext
    return cipher.nonce + tag + ciphertext

def decrypt_bytes(blob: bytes) -> bytes:
    # blob structure: nonce(16) + tag(16) + ciphertext
    if len(blob) < 32:
        raise ValueError("blob too short")
    nonce = blob[:16]
    tag = blob[16:32]
    ciphertext = blob[32:]
    cipher = AES.new(key_bytes, AES.MODE_GCM, nonce=nonce)
    data = cipher.decrypt_and_verify(ciphertext, tag)
    return data

@app.route("/upload", methods=["POST"])
def upload():
    if "file" not in request.files:
        return jsonify({"error": "no file part"}), 400
    f = request.files["file"]
    if f.filename == "":
        return jsonify({"error": "no filename"}), 400

    # basic size check (read into memory — for big files implement streaming)
    data = f.read()
    if len(data) > MAX_FILE_SIZE:
        return jsonify({"error": "file too large"}), 413

    # sanitize filename (very basic)
    original_name = os.path.basename(f.filename)

    # encrypt
    encrypted = encrypt_bytes(data)

    # store file as uuid
    file_id = str(uuid.uuid4())
    stored_name = f"{file_id}.bin"
    path = os.path.join(STORAGE_DIR, stored_name)
    with open(path, "wb") as fd:
        fd.write(encrypted)

    # save metadata
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("INSERT INTO files (id, original_name, stored_name, content_type, size, uploaded_at) VALUES (?, ?, ?, ?, ?, ?)",
              (file_id, original_name, stored_name, f.mimetype, len(data), datetime.utcnow().isoformat()))
    conn.commit()
    conn.close()

    return jsonify({"id": file_id, "original_name": original_name}), 201

import io, os, sqlite3
@app.route('/download/<file_id>', methods=['GET'])
def download(file_id):
    conn = sqlite3.connect('files.db')
    c = conn.cursor()
    c.execute("SELECT original_name, stored_name FROM files WHERE id = ?", (file_id,))
    row = c.fetchone()
    conn.close()

    if row is None:
        return jsonify({"error": "File not found"}), 404

    original_name, stored_name = row
    file_path = os.path.join("storage", stored_name)

    if not os.path.exists(file_path):
        return jsonify({"error": "Encrypted file missing from storage"}), 404

    # Read encrypted data from file
    with open(file_path, "rb") as f:
        encrypted_data = f.read()

    # Decrypt the data
    nonce = encrypted_data[:16]
    ciphertext = encrypted_data[16:]

    cipher = AES.new(bytes.fromhex(os.environ['FILE_KEY']), AES.MODE_EAX, nonce=nonce)
    decrypted_data = cipher.decrypt(ciphertext)

    # Send decrypted file
    return send_file(
        io.BytesIO(decrypted_data),
        as_attachment=True,
        download_name=original_name
    )


#@app.route("/download/<file_id>", methods=["GET"])
#def download(file_id):
    # lookup
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT original_name, stored_name, content_type FROM files WHERE id = ?", (file_id,))
    row = c.fetchone()
    conn.close()
    if not row:
        abort(404)
    original_name, stored_name, content_type = row
    path = os.path.join(STORAGE_DIR, stored_name)
    if not os.path.isfile(path):
        abort(404)

    # read and decrypt
    with open(path, "rb") as fd:
        blob = fd.read()
    try:
        data = decrypt_bytes(blob)
    except Exception as e:
        app.logger.error("Decrypt failed: %s", e)
        abort(500)

    bio = BytesIO(data)
    bio.seek(0)
    # send as attachment
    return send_file(bio, mimetype=content_type or "application/octet-stream",
                     as_attachment=True, download_name=original_name)

if __name__ == "__main__":
    # Warning: dev server. Use gunicorn/uvicorn + TLS for real deployment.
    app.run(host="0.0.0.0", port=5000, debug=True)
