# app.py
import os
import sqlite3
import uuid
import hashlib
from datetime import datetime
from flask import Flask, request, jsonify, send_file, abort, session
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from io import BytesIO
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from flask import Flask, request, jsonify, send_file, redirect, url_for
from hashlib import sha256
import base64
import sys
from werkzeug.utils import secure_filename
from flask_login import LoginManager
import datetime

app = Flask(__name__)
app.secret_key = "super-secret-key"

# --- LOGIN SETUP ---
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"

# Dummy user for demo
users = {"admin": {"password": "password123"}}

class User(UserMixin):
    def __init__(self, id):
        self.id = id

    def get_id(self):
        return str(self.id)

ALLOWED_EXTENSIONS = {"txt", "pdf", "png", "jpg", "jpeg", "gif"}

def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )

@login_manager.user_loader
def load_user(user_id):
    if user_id in users:
        return User(user_id)
    return None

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

#app = Flask(__name__)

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
            file_hash TEXT,
            uploaded_at TEXT
        )
    ''')
    conn.commit()
    conn.close()

init_db()

def encrypt_bytes_gcm(key: bytes, plaintext: bytes):
    nonce = get_random_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return nonce + tag + ct  # store in this order

def decrypt_bytes_gcm(key: bytes, blob: bytes):
    nonce, tag, ct = blob[:12], blob[12:28], blob[28:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ct, tag)


@app.route('/login', methods=['POST'])
def login():
    try:
        # Expecting JSON payload
        data = request.get_json()
        if not data:
            return jsonify({"error": "Missing JSON body"}), 400

        username = data.get("username")
        password = data.get("password")

        if not username or not password:
            return jsonify({"error": "Missing username or password"}), 400

        if username == "admin" and password == "password123":
            session["user"] = username
            return jsonify({"message": "Login successful"}), 200
        else:
            return jsonify({"error": "Invalid credentials"}), 401

    except Exception as e:
        return jsonify({"error": f"Server error: {str(e)}"}), 500


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    return jsonify({"message": "Logged out successfully"})


UPLOAD_FOLDER = 'uploads'
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = MAX_FILE_SIZE



# === ROUTES ===
@app.route("/upload", methods=["POST"])
@login_required
def upload():
    # Option 1: Handle normal file uploads
    if "file" in request.files:
        f = request.files["file"]

        if f.filename == "":
            return jsonify({"error": "no filename"}), 400

        if not allowed_file(f.filename):
            return jsonify({"error": "file type not allowed"}), 400

        filename = secure_filename(f.filename)
        file_data = f.read()

    # Option 2: Handle raw body uploads
    else:
        file_data = request.get_data()
        if not file_data:
            return jsonify({"error": "no file found"}), 400
        filename = "uploaded_raw.bin"

    # Basic size check
    if len(file_data) > MAX_FILE_SIZE:
        return jsonify({"error": "file too large"}), 413

    # Compute hash
    file_hash = hashlib.sha256(file_data).hexdigest()

    # Encrypt file
    encrypted = encrypt_bytes_gcm(key_bytes, file_data)

    # Save with UUID
    file_id = str(uuid.uuid4())
    stored_name = f"{file_id}.bin"
    path = os.path.join(STORAGE_DIR, stored_name)
    os.makedirs(STORAGE_DIR, exist_ok=True)
    with open(path, "wb") as fd:
        fd.write(encrypted)

    # Save metadata
    import datetime

    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute(
        """INSERT INTO files (id, original_name, stored_name, content_type, size, file_hash, uploaded_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (
            file_id, 
            filename, 
            stored_name, 
            "application/octet-stream", 
            len(file_data), 
            file_hash, 
            datetime.datetime.now(datetime.timezone.utc).isoformat()
))
    conn.commit()
    conn.close()

    return jsonify({
        "id": file_id,
        "original_name": filename,
        "hash": file_hash
    }), 201


@app.route("/download/<file_id>", methods=["GET"])
@login_required
def download(file_id):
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

    with open(path, "rb") as fd:
        blob = fd.read()
    try:
       data = decrypt_bytes_gcm(key_bytes, blob)
    except Exception as e:
        app.logger.error("Decrypt failed: %s", e)
        abort(500)

    bio = BytesIO(data)
    bio.seek(0)
    return send_file(bio, mimetype=content_type or "application/octet-stream",
                     as_attachment=True, download_name=original_name)

# === START SERVER ===
if __name__ == "__main__":
    use_ssl = "--ssl" in sys.argv
    print("\n📜 Registered Flask Routes:")
    for rule in app.url_map.iter_rules():
        print(f"  {rule}")
    print("======================================\n")

    if use_ssl:
        app.run(host="0.0.0.0", port=5000, ssl_context=("cert.pem", "key.pem"), debug=True)
    else:
        app.run(host="0.0.0.0", port=5000, debug=True)

# === START SERVER ===
#if __name__ == "__main__":
    #ssl_mode = "--ssl" in sys.argv

    # Debug route print
    #print("\n📜 Registered Flask Routes:")
   # for rule in app.url_map.iter_rules():
   #     print(f"  {rule}")
    #print("======================================\n")

    #if ssl_mode:
       # if not (os.path.isfile("cert.pem") and os.path.isfile("key.pem")):
            # sys.exit(1)
        #print("🚀 Starting File Portal with HTTPS (SSL enabled)...")
        #app.run(host="0.0.0.0", port=5000, ssl_context=("cert.pem", "key.pem"), debug=True)
    #else:
       # print("🚀 Starting File Portal with HTTP (no SSL)...")
        #app.run(host="0.0.0.0", port=5000, debug=True)