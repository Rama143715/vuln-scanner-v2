# 🛡️ Network Vulnerability Scanner v2 (No Nmap)

A web-based network vulnerability scanner built with **pure Python** — no Nmap required!

## Features
- 🔍 Open Port Detection (Pure Python Sockets)
- ⚙️ Service & Banner Detection
- 🖥️ OS Detection via TTL
- ⚠️ CVE Lookup via NIST NVD API
- ⚡ Multi-threaded scanning (50 threads)

## Tech Stack
- Python + Flask
- Pure Python `socket` + `concurrent.futures`
- NIST NVD API (CVE database)

## Run Locally
```bash
pip install -r requirements.txt
python app.py
```
Visit: http://localhost:5000

## Deploy on Render
1. Push to GitHub
2. New Web Service on Render
3. Build Command: `pip install -r requirements.txt`
4. Start Command: `gunicorn app:app`

## Author
**B Pavan** — Cybersecurity Enthusiast | CEH v13 (In Progress)
