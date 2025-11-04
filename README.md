\# Secure File Portal (Flask + AES Encryption)



\## Overview

A secure file upload/download portal that encrypts files at rest using AES-GCM

and serves them via HTTPS for in-transit protection.



\## Features

\- AES-256-GCM encryption for files

\- Authentication using Flask-Login

\- HTTPS mode with self-signed certificates

\- SQLite metadata tracking

\- Secure uploads/downloads with integrity hashes



\## Setup

```bash

git clone <repo\_url>

cd file-portal

pip install -r requirements.txt

export FILE\_KEY=$(python -c "import os,binascii; print(binascii.hexlify(os.urandom(32)).decode())")

python app.py





\## HTTPS Mode

openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem -days 365 -nodes

python app.py --ssl





\##USAGE

\#login
curl -X POST http://127.0.0.1:5000/login -H "Content-Type: application/json" -d '{"username":"admin","password":"password123"}' -c cookies.txt



\#Upload
curl -b cookies.txt -F "file=@test.txt" http://127.0.0.1:5000/upload


#Download
curl -b cookies.txt -O -J http://127.0.0.1:5000/download/<file\_id>








