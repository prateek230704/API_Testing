# 🔒 API Security Scanner

Scans REST APIs against the **OWASP API Security Top 10** and produces
terminal, JSON, and HTML reports.

---

## 📁 Project Structure

```
api_security_scanner/
├── core/
│   ├── __init__.py
│   └── base_scanner.py        ← Shared base class, Vulnerability & ScanResult dataclasses
├── scanners/
│   ├── __init__.py
│   ├── sqli_scanner.py        ← SQL Injection (error / boolean / time-based)
│   ├── auth_scanner.py        ← Auth bypass, default creds, JWT flaws
│   ├── idor_scanner.py        ← BOLA/IDOR, mass assignment, enumeration
│   └── rate_limit_scanner.py  ← Rate limiting, brute-force, pagination abuse
├── report/
│   ├── __init__.py
│   ├── report_generator.py    ← Terminal, JSON, HTML reports
│   └── scan_history.py        ← Persist and compare scan results
├── main.py                    ← CLI entry point
├── vulnerable_api.py          ← Intentionally vulnerable Flask API (for testing)
├── sample_endpoints.json      ← Example endpoint config
└── requirements.txt
```

---

## ⚙️ Setup in VS Code

### Step 1 — Open the folder

1. Unzip / copy the `api_security_scanner` folder somewhere on your machine.
2. Open **VS Code**, press **Ctrl+K Ctrl+O** (or File → Open Folder) and select it.

---

### Step 2 — Create a virtual environment

Open the **integrated terminal** (`` Ctrl+` ``):

```bash
# Windows
python -m venv .venv
.venv\Scripts\activate

# macOS / Linux
python3 -m venv .venv
source .venv/bin/activate
```

---

### Step 3 — Install dependencies

```bash
pip install -r requirements.txt
```

---

### Step 4 — Select the interpreter in VS Code

1. Press **Ctrl+Shift+P** → type **Python: Select Interpreter**
2. Choose the `.venv` option (it will show the path to `.venv\Scripts\python.exe`)

---

### Step 5 — Start the vulnerable test API

Open a **new terminal tab** and run:

```bash
python vulnerable_api.py
```

You should see:
```
⚠️  Vulnerable test API running on http://localhost:5000
```

> Keep this terminal running while you scan.

---

### Step 6 — Run the scanner

Open **another terminal tab** and run any of these:

```bash
# Full scan (all 4 modules) against the local vulnerable API
python main.py --target http://localhost:5000

# Only SQLi and auth tests
python main.py --target http://localhost:5000 --modules sqli auth

# Use a custom endpoints file
python main.py --target http://localhost:5000 --endpoints sample_endpoints.json

# Pass a JWT token (obtained from /api/login)
python main.py --target http://localhost:5000 --jwt YOUR_TOKEN_HERE

# More verbose output + custom burst count for rate-limit tests
python main.py --target http://localhost:5000 --verbose --burst 50

# View scan history
python main.py --history

# Compare two past scans
python main.py --compare 1 2
```

---

### Step 7 — View reports

After a scan, two report files are created in the project root:

| File | How to open |
|------|-------------|
| `scan_report_TIMESTAMP.json` | Any text editor or VS Code |
| `scan_report_TIMESTAMP.html` | Double-click → opens in browser |

---

## 🧩 Scanner Modules

| Module | OWASP Category | What it tests |
|--------|---------------|---------------|
| `sqli` | API3:2023 Injection | Error-based, boolean-blind, time-based SQLi |
| `auth` | API2:2023 Broken Authentication | Missing auth, default creds, JWT none-alg, weak secrets, token leakage |
| `idor` | API1:2023 BOLA/IDOR | Horizontal & vertical privilege escalation, ID enumeration, mass assignment |
| `ratelimit` | API4:2023 Resource Consumption | Missing rate limits, login brute-force, pagination abuse, large payloads |

---

## 📝 Custom Endpoint File Format (`endpoints.json`)

```json
[
  {
    "path": "/api/users/1",
    "method": "GET",
    "auth_required": true,
    "params": { "id": "1" },
    "body": {},
    "headers": { "X-Custom-Header": "value" }
  }
]
```

---

## ⚠️ Legal Notice

Only scan APIs you **own or have explicit written permission to test**.
Unauthorised scanning is illegal. The `vulnerable_api.py` server is for
local lab use only — never expose it to the internet.
