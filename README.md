# CCY4104 Web Security — Harbor Password Reset & Account Recovery Lab

**Institution:** Arab Academy for Science, Technology and Maritime Transport (AASTMT), College of Computing and Information Technology  
**Course:** Web Security (CCY4104) — 12th Project  
**Lecturer:** Dr. Emad Ramadan  
**TAs:** Abdelrahman Solyman and Mohamed El-Sayed  
**Team Members:** Mohamed Ashraf (`231003544`), Ibrahim Elsayed (`231010797`), Mohamed Elsayed (`231003859`)

Harbor is a local coursework lab comparing **15 password-reset and account-recovery vulnerabilities** and their corresponding mitigations across four independent builds:

| Implementation | Folder | Runtime & Storage | Local URL |
|---|---|---|---|
| Vulnerable PHP | `Vulnerable/PHP/` | XAMPP PHP + MariaDB `recoverlab` | `http://localhost/12th%20web%20security/Vulnerable/PHP/` |
| Secure PHP | `Secure/PHP/` | XAMPP PHP + MariaDB `recoverlab_protected` | `http://localhost/12th%20web%20security/Secure/PHP/` |
| Vulnerable Python | `Vulnerable/Python/` | Flask + `data/vulnerable.sqlite` | `http://127.0.0.1:8082/` |
| Secure Python | `Secure/Python/` | Flask + `data/secure.sqlite` | `http://127.0.0.1:8083/` |

> **Local-only safety notice:** All accounts, `.test` email addresses, `+1555...` phone numbers, simulated inboxes, SMS logs, MFA push prompts, and support tickets are fictional local fixtures. Keep all servers bound to localhost/loopback. Never expose intentionally vulnerable builds to external networks or use real credentials.

---

## Project Structure

```text
12th web security/
├── Vulnerable/
│   ├── PHP/          # Vulnerable Harbor web app (MariaDB: recoverlab)
│   └── Python/       # Vulnerable Flask PoC & 15 exploit tests (port 8082)
├── Secure/
│   ├── PHP/          # Protected Harbor web app (MariaDB: recoverlab_protected)
│   └── Python/       # Protected Flask PoC & mitigation tests (port 8083)
├── report/           # REPORT.pdf and REPORT.docx with embedded screenshots
├── screenshots/      # Organized browser & test captures for all 4 builds
├── run_tests.py      # Unified test runner across all 4 builds
├── index.php         # Root redirect to Vulnerable/PHP/
├── .htaccess         # Apache protection for internal/Python/report directories
└── README.md
```

---

## Requirements

- **XAMPP** (Apache + PHP 8.x + MariaDB/MySQL) installed at `C:\xampp`
- **Python 3.10+** with `Flask`, `Werkzeug`, and `requests` (see `requirements.txt` in each Python folder)

---

## Setup & Running

### 1. PHP Applications (XAMPP)

1. Place this project at `C:\xampp\htdocs\12th web security`.
2. Start **Apache** and **MySQL** in the XAMPP Control Panel.
3. Import the two independent MariaDB databases in phpMyAdmin (or via `mysql.exe`):
   - **Vulnerable DB:** `Vulnerable/PHP/database/schema.sql`, then `Vulnerable/PHP/database/seed.sql` (creates `recoverlab`).
   - **Secure DB:** `Secure/PHP/database/schema.sql`, then `Secure/PHP/database/seed.sql` (creates `recoverlab_protected`).
4. Open in your browser:
   - Vulnerable PHP: `http://localhost/12th%20web%20security/Vulnerable/PHP/`
   - Secure PHP: `http://localhost/12th%20web%20security/Secure/PHP/`

Environment overrides (optional): `HARBOR_DB_NAME`, `HARBOR_PROTECTED_DB_NAME`, `HARBOR_PROTECTED_BASE_URL`.

### 2. Python Applications (Flask)

Run each Python build independently in its own terminal:

**Vulnerable Python (port 8082):**
```powershell
cd "C:\xampp\htdocs\12th web security\Vulnerable\Python"
py -m pip install -r requirements.txt
py app.py
```

**Secure Python (port 8083):**
```powershell
cd "C:\xampp\htdocs\12th web security\Secure\Python"
py -m pip install -r requirements.txt
py app.py
```

*(Alternative launchers `py vulnerable.py` and `py protected.py` are also provided.)*

---

## Fictional Demo Credentials

All 15 seeded fictional accounts use password `demo123`:

| Username | Email | Phone | Role in Tests |
|---|---|---|---|
| `alex.morgan` | `alex@example.test` | `+15550001001` | Primary / Attacker A |
| `jordan.lee` | `jordan@example.test` | `+15550001002` | Victim B (IDOR/SMS/Support) |
| `casey.rivera` | `casey@example.test` | `+15550001003` | Additional test user |

---

## Running Tests

### Run all four implementations from root

```powershell
cd "C:\xampp\htdocs\12th web security"
py run_tests.py
```

This runs:
- Vulnerable Python registration, login, and 15 attack scenarios (temporary SQLite DB).
- Secure Python registration, login, verified reset, and 15 mitigation scenarios (temporary SQLite DB).
- Vulnerable vs. Secure PHP signup, signin, session isolation, and 15 comparison scenarios (disposable PID-suffixed MariaDB test databases dropped automatically on exit).

### Run individual Python suites

```powershell
cd "C:\xampp\htdocs\12th web security\Vulnerable\Python"
py run_demo.py --test

cd "C:\xampp\htdocs\12th web security\Secure\Python"
py run_demo.py --test
```

Pass `--attack N` (1–15) to run a single scenario.

---

## Covered Attacks & Expected Outcomes

| # | Attack Technique | Vulnerable Outcome | Secure Outcome |
|---:|---|---|---|
| 1 | User Enumeration | Discloses account existence & email | Generic response for all inputs |
| 2 | Host-Header Poisoning | Trusts `X-Forwarded-Host` in reset URL | Uses fixed configured `BASE_URL` |
| 3 | Weak / Predictable Reset Tokens | Predictable `RL-<uid>-<rid>` token | 256-bit random token, SHA-256 hash stored |
| 4 | Reset-Token Leakage & Referer Exposure | Token in URL & Referer stored in DB | Token omitted from URL; `Referrer-Policy: no-referrer` |
| 5 | OTP Brute Force & Replay | Reusable 4/6-digit OTP, no lockout | Hashed 6-digit OTP, max attempts, single-use |
| 6 | Security Questions / KBA | Weak seeded answer verifies recovery | KBA-only recovery rejected (`403`) |
| 7 | Email Account Takeover | Any user can open `/mailbox/<id>` | Owner-only session enforced (`403`) |
| 8 | SMS Recovery & SIM Swapping | Unverified phone reassignment accepted | Unverified transfer rejected (`403`) |
| 9 | Recovery-Contact Change Abuse | Cross-account contact update succeeds | Requires owner session + password (`403` otherwise) |
| 10 | Parameter Tampering / IDOR | Account/recovery IDs expose victim data | Strict session ownership check (`403`) |
| 11 | Recovery Workflow Logic Flaws | Skips OTP verification; replays reset | Enforces verified stage, latest request, single-use |
| 12 | Recovery-Request Flooding | Unlimited recovery requests allowed | Rate-limited (`429`) per identifier & IP |
| 13 | MFA Replacement & Recovery-Code Abuse | Reusable code replaces MFA without auth | Requires password + consumes single-use code |
| 14 | MFA Fatigue / Push Bombing | Floods up to 5 pending prompts; easy approve | Single pending prompt limit (`429`); step-up required |
| 15 | Help-Desk Vishing & Override | Support override resets victim password | Direct customer override blocked (`403`) |

---

## GitHub Repository

The team's GitHub repository URL is:

https://github.com/Mohamed288k/12th-Project-Implementation-of-Web-Security-Topics/tree/main

To publish updated local changes to that repository:

```powershell
cd "C:\xampp\htdocs\12th web security"
git add Vulnerable/ Secure/ report/ screenshots/ README.md run_tests.py index.php .htaccess
git commit -m "CCY4104 Harbor Password Reset and Account Recovery Security Lab"
git push -u origin main
```
