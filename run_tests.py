"""Unified local validation runner for all four CCY4104 Harbor builds.

Coordinates:
1. Vulnerable Python test suite (Vulnerable/Python/run_demo.py --test)
2. Secure Python test suite (Secure/Python/run_demo.py --test)
3. Vulnerable PHP and Secure PHP workflow, session-isolation, and 15-scenario comparisons
"""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MYSQL = Path(r'C:\xampp\mysql\bin\mysql.exe')
PHP = Path(r'C:\xampp\php\php.exe')
VULN_DB = f'recoverlab_php_test_{os.getpid()}'
PROTECTED_DB = f'recoverlab_protected_test_{os.getpid()}'

ATTACK_NAMES = [
    'User Enumeration',
    'Host-Header Poisoning',
    'Weak / Predictable Reset Tokens',
    'Reset-Token Leakage and Referer Exposure',
    'OTP Brute Force and Replay',
    'Security Questions / KBA',
    'Email Account Takeover',
    'SMS Recovery and SIM Swapping',
    'Recovery-Contact Change Abuse',
    'Parameter Tampering / IDOR',
    'Recovery Workflow Logic Flaws',
    'Recovery-Request Flooding and Lockout Abuse',
    'MFA Replacement and Recovery-Code Abuse',
    'MFA Fatigue / Push Bombing',
    'Help-Desk Vishing and Social Engineering',
]


def mysql(sql, database=None):
    command = [str(MYSQL), '-u', 'root', '--default-character-set=utf8mb4', '-N', '-B']
    if database:
        command.extend(['--database', database])
    command.extend(['-e', sql])
    result = subprocess.run(command, capture_output=True, text=True, encoding='utf-8', timeout=60)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or 'MariaDB command failed')
    return result.stdout.strip()


def mysql_input(sql):
    result = subprocess.run(
        [str(MYSQL), '-u', 'root', '--default-character-set=utf8mb4'],
        input=sql,
        capture_output=True,
        text=True,
        encoding='utf-8',
        timeout=120,
    )
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or 'MariaDB import failed')


def initialize_database(database, schema_path, seed_path, old_name):
    mysql(f'DROP DATABASE IF EXISTS `{database}`;')
    schema = schema_path.read_text(encoding='utf-8').replace(old_name, database)
    seed = seed_path.read_text(encoding='utf-8').replace(old_name, database)
    mysql_input(schema)
    mysql_input(seed)


class LocalClient:
    def __init__(self, base_url):
        self.base_url = base_url.rstrip('/')
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookies)
        )

    def get(self, path, headers=None):
        request = urllib.request.Request(self.base_url + path, headers=headers or {})
        return self._send(request)

    def post(self, fields, headers=None):
        request = urllib.request.Request(
            self.base_url + '/index.php',
            data=urllib.parse.urlencode(fields).encode('utf-8'),
            headers={'Content-Type': 'application/x-www-form-urlencoded', **(headers or {})},
        )
        return self._send(request)

    def _send(self, request):
        try:
            response = self.opener.open(request, timeout=10)
            return response.status, response.read().decode('utf-8', errors='replace')
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode('utf-8', errors='replace')


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def start_php_server(root, port, db_env):
    environment = os.environ.copy()
    environment[db_env[0]] = db_env[1]
    process = subprocess.Popen(
        [str(PHP), '-S', f'127.0.0.1:{port}', '-t', str(root)],
        cwd=str(root),
        env=environment,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.25)
    base_url = f'http://127.0.0.1:{port}'
    for _ in range(60):
        if process.poll() is not None:
            raise RuntimeError(f'PHP server on {port} exited before readiness')
        try:
            with urllib.request.urlopen(base_url + '/', timeout=1) as response:
                if response.status == 200 and process.poll() is None:
                    return process, base_url
        except (urllib.error.URLError, TimeoutError):
            time.sleep(0.25)
    process.terminate()
    raise RuntimeError(f'PHP server on {port} did not become ready')


def latest_request(database, user_id):
    return int(mysql(
        f'SELECT id FROM recovery_requests WHERE user_id={int(user_id)} ORDER BY id DESC LIMIT 1;',
        database,
    ))


def check_php_auth_and_isolation(vulnerable_base, protected_base):
    for label, base, cookie_name in (
        ('Vulnerable PHP', vulnerable_base, 'HARBOR_VULN_SESSID'),
        ('Secure PHP', protected_base, 'HARBOR_PROTECTED_SESSID'),
    ):
        client = LocalClient(base)
        status, body = client.post({
            'action': 'signup',
            'full_name': 'Audit Student',
            'username': 'audit.student',
            'email': 'audit.student@example.test',
            'phone': '+15550009911',
            'password': 'Audit!Password123',
            'confirm_password': 'Audit!Password123',
            'question': 'What was the name of your first pet?',
            'answer': 'comet',
        })
        require(status == 200 and 'Hello, Audit' in body, f'{label} signup failed')
        require(any(c.name == cookie_name for c in client.cookies), f'{label} cookie missing')
        client.get('/index.php?action=logout')
        status, body = client.post({
            'action': 'signin',
            'identifier': 'audit.student',
            'password': 'Audit!Password123',
        })
        require(status == 200 and 'Hello, Audit' in body, f'{label} signin failed')

    vulnerable = LocalClient(vulnerable_base)
    vulnerable.post({'action': 'signin', 'identifier': 'alex.morgan', 'password': 'demo123'})
    cookies = list(vulnerable.cookies)
    cookie_header = '; '.join(f'{c.name}={c.value}' for c in cookies)
    protected = LocalClient(protected_base)
    status, _ = protected.get('/index.php?page=profile&user_id=1', headers={'Cookie': cookie_header})
    require(status == 403, 'Vulnerable PHP session authorized a protected account page')
    require(not any(c.name == 'HARBOR_PROTECTED_SESSID' for c in cookies), 'Cookie isolation mismatch')
    return 'PASS | PHP signup, signin, and session isolation verified.'


def run_php_scenario(number, vulnerable_base, protected_base):
    initialize_database(
        VULN_DB,
        ROOT / 'Vulnerable' / 'PHP' / 'database' / 'schema.sql',
        ROOT / 'Vulnerable' / 'PHP' / 'database' / 'seed.sql',
        'recoverlab',
    )
    initialize_database(
        PROTECTED_DB,
        ROOT / 'Secure' / 'PHP' / 'database' / 'schema.sql',
        ROOT / 'Secure' / 'PHP' / 'database' / 'seed.sql',
        'recoverlab_protected',
    )
    vulnerable = LocalClient(vulnerable_base)
    protected = LocalClient(protected_base)

    if number == 1:
        known_status, known = protected.post({'action': 'forgot', 'identifier': 'alex@example.test'})
        missing_status, missing = protected.post({'action': 'forgot', 'identifier': 'nobody@example.test'})
        require(known_status == missing_status == 200, 'Protected account lookup statuses differed')
        require(
            'If an account exists, recovery instructions have been sent.' in known
            and 'If an account exists, recovery instructions have been sent.' in missing,
            'Protected account lookup messages differed',
        )
        vuln_known = vulnerable.post({'action': 'forgot', 'identifier': 'alex@example.test'})[1]
        vuln_missing = vulnerable.post({'action': 'forgot', 'identifier': 'nobody@example.test'})[1]
        require('alex@example.test' in vuln_known and 'could not find an account' in vuln_missing,
                'Vulnerable enumeration behavior was not observed')
    elif number == 2:
        vulnerable.post({'action': 'forgot', 'identifier': 'alex@example.test'},
                        {'X-Forwarded-Host': 'reset.audit.test'})
        protected.post({'action': 'forgot', 'identifier': 'alex@example.test'},
                       {'X-Forwarded-Host': 'reset.audit.test'})
        vuln_url = mysql('SELECT reset_url FROM email_messages WHERE user_id=1 ORDER BY id DESC LIMIT 1;', VULN_DB)
        protected_url = mysql('SELECT reset_url FROM email_messages WHERE user_id=1 ORDER BY id DESC LIMIT 1;', PROTECTED_DB)
        require('reset.audit.test' in vuln_url, 'Vulnerable Host header was not used')
        require('reset.audit.test' not in protected_url, 'Protected reset URL trusted the Host header')
    elif number == 3:
        vulnerable.post({'action': 'forgot', 'identifier': 'alex@example.test'})
        protected.post({'action': 'forgot', 'identifier': 'alex@example.test'})
        vuln_token = mysql('SELECT token FROM reset_tokens WHERE user_id=1 ORDER BY id DESC LIMIT 1;', VULN_DB)
        protected_token = mysql('SELECT token FROM reset_tokens WHERE user_id=1 ORDER BY id DESC LIMIT 1;', PROTECTED_DB)
        require(re.fullmatch(r'RL-1-\d+', vuln_token) is not None, 'Predictable vulnerable token not observed')
        require(re.fullmatch(r'[a-f0-9]{64}', protected_token) is not None,
                'Protected database does not store a token hash')
    elif number == 4:
        vulnerable.get('/referer.php', {'Referer': 'http://127.0.0.1/reset?token=RL-1-1'})
        _, protected_body = protected.get('/referer.php', {'Referer': 'http://127.0.0.1/reset?token=secret'})
        vuln_referer = mysql(
            "SELECT referer FROM request_attempts WHERE identifier='referer-log' ORDER BY id DESC LIMIT 1;",
            VULN_DB,
        )
        require('token=RL-1-1' in vuln_referer, 'Vulnerable Referer was not stored')
        require('Not collected' in protected_body, 'Protected Referer endpoint disclosed the header')
        require(mysql("SELECT COUNT(*) FROM request_attempts WHERE referer IS NOT NULL;", PROTECTED_DB) == '0',
                'Protected database contains a Referer value')
    elif number == 5:
        vulnerable.post({'action': 'forgot', 'identifier': 'alex@example.test'})
        vuln_request = latest_request(VULN_DB, 1)
        vuln_code = mysql(
            f'SELECT code FROM otp_codes WHERE recovery_request_id={vuln_request} ORDER BY id DESC LIMIT 1;',
            VULN_DB,
        )
        first = vulnerable.post({'action': 'verify_otp', 'request_id': vuln_request, 'code': vuln_code})
        second = vulnerable.post({'action': 'verify_otp', 'request_id': vuln_request, 'code': vuln_code})
        require(first[0] == second[0] == 200, 'Vulnerable OTP replay was not accepted')

        protected.post({'action': 'signin', 'identifier': 'alex.morgan', 'password': 'demo123'})
        protected.post({'action': 'forgot', 'identifier': 'alex@example.test'})
        protected_request = latest_request(PROTECTED_DB, 1)
        _, inbox = protected.get('/index.php?page=messages')
        match = re.search(r'Verification code: (\d{6})', inbox)
        require(match is not None, 'Protected local inbox did not contain its simulated code')
        code = match.group(1)
        first = protected.post({'action': 'verify_otp', 'request_id': protected_request, 'code': code})
        second = protected.post({'action': 'verify_otp', 'request_id': protected_request, 'code': code})
        require('Verification accepted' in first[1] and second[0] == 400,
                'Protected OTP replay was not rejected')
    elif number == 6:
        vulnerable_status, vulnerable_body = vulnerable.post(
            {'action': 'security_answer', 'user_id': 1, 'request_id': 1, 'answer': 'blue'}
        )
        protected_status, _ = protected.post(
            {'action': 'security_answer', 'user_id': 1, 'request_id': 1, 'answer': 'blue'}
        )
        require(vulnerable_status == 200 and 'Security answer accepted' in vulnerable_body,
                'Vulnerable KBA behavior was not observed')
        require(protected_status == 403, 'Protected app accepted a KBA-only recovery')
    elif number == 7:
        vulnerable.post({'action': 'signin', 'identifier': 'alex.morgan', 'password': 'demo123'})
        protected.post({'action': 'signin', 'identifier': 'alex.morgan', 'password': 'demo123'})
        vuln_status, vuln_inbox = vulnerable.get('/index.php?page=messages&mailbox_user_id=2')
        protected_status, _ = protected.get('/index.php?page=messages&mailbox_user_id=2')
        require(vuln_status == 200 and 'Security code' in vuln_inbox,
                'Vulnerable cross-account mailbox was unavailable')
        require(protected_status == 403, 'Protected app allowed cross-account mailbox access')
    elif number == 8:
        vulnerable.post({'action': 'sim_swap', 'phone': '+15550001002', 'attacker_id': 1})
        protected_status, _ = protected.post(
            {'action': 'sim_swap', 'phone': '+15550001002', 'attacker_id': 1}
        )
        owner = mysql("SELECT user_id FROM phone_number_assignments WHERE phone='+15550001002';", VULN_DB)
        protected_owner = mysql(
            "SELECT user_id FROM phone_number_assignments WHERE phone='+15550001002';", PROTECTED_DB
        )
        require(owner == '1', 'Vulnerable phone assignment did not transfer')
        require(protected_status == 403 and protected_owner == '2', 'Protected phone assignment was changed')
    elif number == 9:
        vulnerable.post({'action': 'signin', 'identifier': 'alex.morgan', 'password': 'demo123'})
        protected.post({'action': 'signin', 'identifier': 'alex.morgan', 'password': 'demo123'})
        before = mysql('SELECT value FROM recovery_contacts WHERE id=3;', PROTECTED_DB)
        vulnerable.post({'action': 'change_contact', 'user_id': 2, 'contact_id': 3,
                         'value': 'changed.audit@example.test'})
        protected_status, _ = protected.post(
            {'action': 'change_contact', 'user_id': 2, 'contact_id': 3,
             'value': 'changed.audit@example.test', 'password': 'demo123'}
        )
        value = mysql('SELECT value FROM recovery_contacts WHERE id=3;', VULN_DB)
        protected_value = mysql('SELECT value FROM recovery_contacts WHERE id=3;', PROTECTED_DB)
        require(value == 'changed.audit@example.test', 'Vulnerable contact change was not observed')
        require(protected_status == 403 and before == 'jordan@example.test'
                and protected_value == before,
                'Protected cross-account contact change was not blocked')
    elif number == 10:
        vulnerable.post({'action': 'signin', 'identifier': 'alex.morgan', 'password': 'demo123'})
        protected.post({'action': 'signin', 'identifier': 'alex.morgan', 'password': 'demo123'})
        vuln_status, vuln_account = vulnerable.get('/index.php?page=account&user_id=2')
        protected_status, _ = protected.get('/index.php?page=account&user_id=2')
        require(vuln_status == 200 and 'Jordan Lee' in vuln_account, 'Vulnerable IDOR was not observed')
        require(protected_status == 403, 'Protected account page allowed an IDOR')
    elif number == 11:
        vulnerable.post({'action': 'forgot', 'identifier': 'alex@example.test'})
        vuln_request = latest_request(VULN_DB, 1)
        vuln_token = mysql(
            f'SELECT token FROM reset_tokens WHERE recovery_request_id={vuln_request};', VULN_DB
        )
        first = vulnerable.post({'action': 'reset', 'request_id': vuln_request,
                                 'token': vuln_token, 'password': 'Direct!Password123'})
        replay = vulnerable.post({'action': 'reset', 'request_id': vuln_request,
                                  'token': vuln_token, 'password': 'Replay!Password123'})
        require(first[0] == replay[0] == 200, 'Vulnerable direct/replay reset was not observed')

        protected.post({'action': 'signin', 'identifier': 'alex.morgan', 'password': 'demo123'})
        protected.post({'action': 'forgot', 'identifier': 'alex@example.test'})
        first_id = latest_request(PROTECTED_DB, 1)
        _, first_inbox = protected.get('/index.php?page=messages')
        token_match = re.search(r'Local reset code: ([a-f0-9]{64})', first_inbox)
        code_match = re.search(r'Verification code: (\d{6})', first_inbox)
        require(token_match is not None and code_match is not None, 'Protected inbox did not contain local proofs')
        before = mysql('SELECT password_hash FROM users WHERE id=1;', PROTECTED_DB)
        direct_status, _ = protected.post({
            'action': 'reset', 'request_id': first_id, 'token': token_match.group(1),
            'password': 'Direct!Password123',
        })
        protected.post({'action': 'forgot', 'identifier': 'alex@example.test'})
        old_otp_status, _ = protected.post({
            'action': 'verify_otp', 'request_id': first_id, 'code': code_match.group(1),
        })
        old_token_status, _ = protected.post({
            'action': 'reset', 'request_id': first_id, 'token': token_match.group(1),
            'password': 'Old!Password123',
        })
        after = mysql('SELECT password_hash FROM users WHERE id=1;', PROTECTED_DB)
        require(direct_status == 403 and old_otp_status == 400 and old_token_status == 403 and before == after,
                'Protected workflow skipping or stale transaction changed account state')
    elif number == 12:
        vuln_statuses = [
            vulnerable.post({'action': 'forgot', 'identifier': 'alex@example.test'})[0]
            for _ in range(6)
        ]
        protected_statuses = [
            protected.post({'action': 'forgot', 'identifier': 'alex@example.test'})[0]
            for _ in range(6)
        ]
        require(vuln_statuses == [200] * 6, 'Vulnerable request flooding did not complete')
        require(protected_statuses == [200, 200, 200, 200, 200, 429],
                'Protected recovery-request rate limit did not engage')
    elif number == 13:
        vulnerable.post({'action': 'replace_mfa', 'user_id': 1, 'method': 'sms', 'code': 'RC-ALEX-ALPHA'})
        vulnerable.post({'action': 'replace_mfa', 'user_id': 1, 'method': 'email', 'code': 'RC-ALEX-ALPHA'})
        vulnerable_total = mysql('SELECT COUNT(*) FROM mfa_methods WHERE user_id=1;', VULN_DB)
        protected.post({'action': 'signin', 'identifier': 'alex.morgan', 'password': 'demo123'})
        first_status, _ = protected.post({
            'action': 'replace_mfa', 'user_id': 1, 'method': 'sms',
            'code': 'RC-ALEX-ALPHA', 'password': 'demo123',
        })
        replay_status, _ = protected.post({
            'action': 'replace_mfa', 'user_id': 1, 'method': 'email',
            'code': 'RC-ALEX-ALPHA', 'password': 'demo123',
        })
        used = mysql('SELECT used_at IS NOT NULL FROM recovery_codes WHERE user_id=1 AND code="RC-ALEX-ALPHA";', PROTECTED_DB)
        require(vulnerable_total == '3', 'Vulnerable MFA factor replacement was not observed')
        require(first_status == 200 and replay_status == 403 and used == '1',
                'Protected reusable recovery code was not blocked')
    elif number == 14:
        vulnerable_before = int(mysql(
            "SELECT COUNT(*) FROM mfa_push_requests WHERE user_id=2 AND status='pending';", VULN_DB
        ))
        vulnerable.post({'action': 'push', 'user_id': 2, 'count': 5})
        vulnerable_count = int(mysql(
            "SELECT COUNT(*) FROM mfa_push_requests WHERE user_id=2 AND status='pending';", VULN_DB
        )) - vulnerable_before
        protected.post({'action': 'signin', 'identifier': 'jordan.lee', 'password': 'demo123'})
        protected_status, _ = protected.post({'action': 'push', 'user_id': 2, 'count': 5})
        second_status, _ = protected.post({'action': 'push', 'user_id': 2, 'count': 5})
        push_id = mysql("SELECT id FROM mfa_push_requests WHERE user_id=2 AND status='pending' ORDER BY id DESC LIMIT 1;", PROTECTED_DB)
        approve_status, _ = protected.post({
            'action': 'approve_push', 'push_id': push_id, 'decision': 'approve',
        })
        protected_count = mysql("SELECT COUNT(*) FROM mfa_push_requests WHERE user_id=2 AND status='pending';", PROTECTED_DB)
        require(vulnerable_count == 5, 'Vulnerable push prompt flood was not observed')
        require(protected_status == 200 and second_status == 429 and approve_status == 403
                and protected_count == '1', 'Protected push controls did not prevent fatigue/replay')
    elif number == 15:
        before = mysql('SELECT password_hash FROM users WHERE id=2;', PROTECTED_DB)
        vulnerable.post({'action': 'support_override', 'ticket_id': 1, 'target_user_id': 2,
                         'password': 'Override!Password123'})
        protected_status, _ = protected.post({
            'action': 'support_override', 'ticket_id': 1, 'target_user_id': 2,
            'password': 'Override!Password123',
        })
        after = mysql('SELECT password_hash FROM users WHERE id=2;', PROTECTED_DB)
        require(mysql('SELECT status FROM support_tickets WHERE id=1;', VULN_DB) == 'resolved',
                'Vulnerable help-desk override was not observed')
        require(protected_status == 403 and before == after
                and mysql('SELECT status FROM support_tickets WHERE id=1;', PROTECTED_DB) == 'open',
                'Protected app completed an unauthenticated support override')
    else:
        raise ValueError(f'Unknown scenario {number}')


def run_python_suite(label, directory):
    print(f'\n== {label} ==', flush=True)
    result = subprocess.run(
        [sys.executable, 'run_demo.py', '--test'],
        cwd=str(directory),
        capture_output=True,
        text=True,
        encoding='utf-8',
    )
    output = result.stdout + result.stderr
    print(output, end='' if output.endswith('\n') else '\n', flush=True)
    if result.returncode:
        raise SystemExit(f'{label} failed with exit code {result.returncode}')
    return output


def run_php_suite():
    print('\n== PHP Vulnerable & Secure Comparison (15 scenarios) ==', flush=True)
    if not MYSQL.exists() or not PHP.exists():
        raise RuntimeError('XAMPP PHP and MariaDB command-line tools are required')
    processes = []
    php_results = {}
    try:
        initialize_database(
            VULN_DB,
            ROOT / 'Vulnerable' / 'PHP' / 'database' / 'schema.sql',
            ROOT / 'Vulnerable' / 'PHP' / 'database' / 'seed.sql',
            'recoverlab',
        )
        initialize_database(
            PROTECTED_DB,
            ROOT / 'Secure' / 'PHP' / 'database' / 'schema.sql',
            ROOT / 'Secure' / 'PHP' / 'database' / 'seed.sql',
            'recoverlab_protected',
        )
        vuln_proc, vuln_base = start_php_server(ROOT / 'Vulnerable' / 'PHP', 8091, ('HARBOR_DB_NAME', VULN_DB))
        processes.append(vuln_proc)
        sec_proc, sec_base = start_php_server(ROOT / 'Secure' / 'PHP', 8092, ('HARBOR_PROTECTED_DB_NAME', PROTECTED_DB))
        processes.append(sec_proc)

        print(check_php_auth_and_isolation(vuln_base, sec_base), flush=True)
        for number, name in enumerate(ATTACK_NAMES, 1):
            run_php_scenario(number, vuln_base, sec_base)
            php_results[number] = 'PASS'
            print(f'{number:02d} | PASS | {name}', flush=True)
    finally:
        for process in reversed(processes):
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
        for database in (VULN_DB, PROTECTED_DB):
            try:
                mysql(f'DROP DATABASE IF EXISTS `{database}`;')
            except Exception:
                pass
    return php_results


def main():
    parser = argparse.ArgumentParser(description='Run all four CCY4104 Harbor test suites')
    parser.add_argument('--json-out', type=Path, help='Optional JSON summary path')
    args = parser.parse_args()

    vuln_py_out = run_python_suite('Vulnerable Python (signup, signin & 15 scenarios)', ROOT / 'Vulnerable' / 'Python')
    sec_py_out = run_python_suite('Secure Python (signup, signin, reset & 15 scenarios)', ROOT / 'Secure' / 'Python')
    php_results = run_php_suite()

    print('\n== Four-Build Test Matrix ==')
    print('| # | Attack | Vulnerable PHP | Secure PHP | Vulnerable Python | Secure Python |')
    print('|---:|---|---|---|---|---|')
    matrix = []
    for idx, name in enumerate(ATTACK_NAMES, 1):
        vp = php_results.get(idx, 'FAIL')
        sp = php_results.get(idx, 'FAIL')
        vpy = 'PASS' if f'test_{idx:02d}_' in vuln_py_out and 'OK' in vuln_py_out else 'FAIL'
        spy = 'PASS' if f'test_{idx:02d}_' in sec_py_out and 'OK' in sec_py_out else 'FAIL'
        print(f'| {idx} | {name} | {vp} | {sp} | {vpy} | {spy} |')
        matrix.append({'id': idx, 'attack': name, 'vuln_php': vp, 'sec_php': sp, 'vuln_py': vpy, 'sec_py': spy})

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(matrix, indent=2), encoding='utf-8')
    print('\nAll four Harbor builds passed their local validation suites.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
