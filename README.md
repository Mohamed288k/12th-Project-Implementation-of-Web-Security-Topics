# Password Reset and Account Recovery Attacks

A local web security project for **Web Security (CCY4104)** at the Arab Academy for Science, Technology and Maritime Transport (AASTMT).

The project demonstrates 15 password-reset and account-recovery attacks using two versions of a fictional web application called **Harbor**:

- **Vulnerable:** Demonstrates how weaknesses in account recovery can expose information or allow unauthorized actions.
- **Secure:** Implements protections against the demonstrated attacks.

Both versions are implemented in Python Flask and PHP. The applications are designed to run locally for educational testing.

## Project Objectives

The project focuses on understanding how weaknesses in password-reset and account-recovery workflows can affect account security.

It demonstrates each selected attack in a vulnerable application, applies a corresponding defense in a separate secure application, and compares the results.

## Implemented Attack Scenarios

The project covers the following 15 scenarios:

1. User Enumeration
2. Host-Header Poisoning
3. Weak and Predictable Reset Tokens
4. Reset-Token Leakage and Referer Exposure
5. OTP Brute Force and Replay
6. Security Questions / Knowledge-Based Authentication (KBA)
7. Email Account Takeover
8. SMS Recovery and SIM Swapping
9. Recovery-Contact Change Abuse
10. Parameter Tampering / Insecure Direct Object Reference (IDOR)
11. Recovery Workflow Logic Flaws
12. Recovery-Request Flooding and Lockout Abuse
13. MFA Replacement and Recovery-Code Abuse
14. MFA Fatigue / Push Bombing
15. Help-Desk Vishing and Social Engineering

Some scenarios, including mailbox takeover, SIM swapping, MFA push fatigue, and help-desk override, are simulated locally. They do not interact with real email providers, mobile carriers, push-notification services, or support staff.

## Project Structure

```text
12th web security/
│
├── Vulnerable/
│   ├── PHP/
│   └── Python/
│
├── Secure/
│   ├── PHP/
│   └── Python/
│
├── REPORT.docx
├── REPORT.pdf
├── README.md
└── run_tests.py
```

Each implementation has its own application code and data store. The vulnerable and secure versions are kept separate to make the comparison easier.

## Technologies

**Python implementation**
- Python
- Flask
- Werkzeug
- SQLite
- Python unittest

**PHP implementation**
- PHP
- Apache (XAMPP)
- MariaDB

## Requirements

To run the project locally, you will need:

- Windows
- Python and pip
- XAMPP
- Apache, PHP, and MariaDB
- A web browser

Use the versions specified in the individual `requirements.txt` files and project configuration. The report describes the tested environment and implementation details.

## Running the Python Applications

### 1. Vulnerable Python Application

Open a terminal and navigate to:

```bash
cd Vulnerable/Python
```

Install the dependencies:

```bash
py -m pip install -r requirements.txt
```

Start the application:

```bash
py app.py
```

The application should be available at:

```text
http://127.0.0.1:8082
```

### 2. Secure Python Application

Open another terminal and navigate to:

```bash
cd Secure/Python
```

Install the dependencies:

```bash
py -m pip install -r requirements.txt
```

Start the application:

```bash
py app.py
```

The application should be available at:

```text
http://127.0.0.1:8083
```

Keep the corresponding terminal running while using each application.

## Running the Python Tests

The Python test suites check the vulnerable and secure implementations.

### Vulnerable Python Tests

```bash
cd Vulnerable/Python
py run_demo.py --test
```

### Secure Python Tests

```bash
cd Secure/Python
py run_demo.py --test
```

The test suites cover the account workflows and the fifteen attack scenarios.

## Running the Combined Tests

From the project root, run:

```bash
py run_tests.py
```

This runner performs the combined validation of the PHP and Python implementations.

Check the terminal output for the actual test results. Test counts and results may change if the source code or test suite is updated.

## Running the PHP Applications with XAMPP

1. Copy the project folder into the XAMPP `htdocs` directory.
2. Start Apache and MySQL from the XAMPP Control Panel.
3. Open phpMyAdmin.
4. Import the database schema and seed files provided inside each PHP implementation.
5. Make sure the vulnerable and secure applications use their own separate databases.
6. Check the database configuration files if your local MariaDB username or password is different.
7. Open the relevant PHP application in your browser.

Example URLs, assuming the project folder is named `12th web security`:

**Vulnerable PHP**

```text
http://localhost/12th%20web%20security/Vulnerable/PHP/
```

**Secure PHP**

```text
http://localhost/12th%20web%20security/Secure/PHP/
```

The URLs may need to be adjusted if you use a different project folder name or XAMPP configuration.

## Testing Approach

The project compares the behavior of the vulnerable and secure applications.

For example:

- The vulnerable version may reveal whether an account exists, while the secure version uses a generic recovery response.
- The vulnerable version may accept a reused OTP, while the secure version rejects it.
- The vulnerable version may allow access to another user's account, while the secure version checks ownership.
- The vulnerable version may accept excessive recovery requests, while the secure version applies rate limiting.

The report contains the project explanation, implementation details, screenshots, and recorded test results.

## Security and Usage Notice

**This project is intended for educational use in a local, isolated environment only.**

All demonstrations should be performed against the supplied local applications using fictional test accounts.

Do not use the vulnerable application against real websites, production systems, or accounts belonging to other people.

Email, SMS, SIM-swapping, push-notification, and help-desk scenarios are local simulations. The project does not perform real-world account takeovers or interact with external service providers.

## Team

Web Security (CCY4104) — 12th Project

- Mohamed Ashraf
- Mohamed Elsayed
- Ibrahim Elsayed

Arab Academy for Science, Technology and Maritime Transport (AASTMT)  
College of Computing and Information Technology

## Project Report

The project report is available in:

- `REPORT.pdf` — Readable report.
- `REPORT.docx` — Editable report.

## References

The project uses security guidance and documentation from OWASP, NIST, MITRE ATT&CK, CWE, PHP, Flask, and Werkzeug.

The complete reference list is included in the project report.
