# HPMS Security Project - Demo and Presentation Guide

This guide explains how to prepare, run, and present every part of the HPMS
security mini-project on Windows using PowerShell.

## 1. What the project demonstrates

The project connects the documentation and implementation:

1. **Architecture and threat modeling** - scope, DFD, STRIDE, and network zones.
2. **Cryptography** - AES-256-GCM, Argon2id, and ECDSA P-256.
3. **Authentication and authorization** - password and TOTP login, JWTs, RBAC,
   ownership checks, and an IDOR comparison.
4. **Network security** - firewall rules, WAF rules, IDS rules, and CI/CD gates.
5. **Reporting** - the final assignment report and supporting Word/PDF files.

The demonstration is intentionally local and in-memory. Do not expose it to the
internet or use the demo credentials, JWT secret, or records as production data.

## 2. Prerequisites

- Windows 10 or Windows 11
- Python 3.11 or 3.12 recommended
- PowerShell
- Tkinter support for the desktop demo
- A second terminal for testing the API, if you demonstrate that part

Check Python:

```powershell
py --version
```

If `py` is unavailable, use `python --version` instead. Use the command that
works consistently for all setup commands below.

## 3. Open the project

Open PowerShell and change to the repository:

```powershell
cd D:\msdownld.tmp\hpms-security
```

If the repository is elsewhere, open PowerShell in the repository folder in
VS Code and confirm the location:

```powershell
Get-Location
Get-ChildItem
```

The root should contain `README.md`, `requirements.txt`, `auth`, `crypto`,
`architecture`, `network`, and `report`.

## 4. Create and activate the environment

Create a virtual environment:

```powershell
py -m venv .venv
```

If activation is blocked by PowerShell policy, use the call operator:

```powershell
& .\.venv\Scripts\Activate.ps1
```

If policy still prevents activation, it is safe to run commands with the direct
Python executable and skip activation:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Without `.venv`, create it first and install dependencies:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

For the rest of this guide, activated environment commands use `python`.
Without activation, replace `python` with `.\.venv\Scripts\python.exe`.

## 5. Verify the installation

```powershell
python --version
python -m pip check
python -m compileall -q crypto auth
```

Expected result:

- Python and pip report normally.
- `pip check` reports no broken dependencies.
- The compile command prints nothing and exits successfully.

## 6. Demo run order

A recommended 10 to 15 minute presentation order is:

1. Present the architecture and DFD.
2. Run the cryptography terminal demo.
3. Run the Tkinter security walkthrough.
4. Optionally run the Flask API.
5. Explain the network and CI/CD artifacts.
6. Finish with the STRIDE findings and final report.

## 7. Architecture walkthrough

Open these files in order:

1. [architecture/scope-and-goals.md](architecture/scope-and-goals.md)
2. [architecture/dfd.mmd](architecture/dfd.mmd)
3. [architecture/stride.md](architecture/stride.md)
4. [network/topology.mmd](network/topology.mmd)
5. [network/firewall-rules.md](network/firewall-rules.md)

Explain:

- The DFD identifies login, record view, record update, and database flows.
- The implementation protects the same patient-record assets.
- The network design separates external, DMZ, application, and data zones.
- STRIDE findings are mapped to specific cryptographic and access-control fixes.

## 8. Cryptography terminal demo

From the repository root, run:

```powershell
python crypto\demo.py
```

If the virtual environment is not activated:

```powershell
.\.venv\Scripts\python.exe crypto\demo.py
```

Presentation points:

### AES-256-GCM

Point out the plaintext record, then the Base64 nonce and ciphertext. Explain
that GCM provides confidentiality and authentication. The decryption step
recovers the original record only when the key and authenticated envelope are
valid.

Expected status:

- Decrypted record matches the plaintext record.
- Ciphertext is not readable as the patient record.

### Argon2id

Point out the password hash, including the algorithm, parameters, salt, and
digest. Explain that the demo never stores the plaintext password.

Expected status:

- Correct password: `VALID`
- Wrong password: `INVALID`

### ECDSA P-256

Explain that the transaction is canonicalized, hashed with SHA-256, and signed
with the private key. The public key verifies the signature.

Expected status:

- Original transaction: `VALID`
- Tampered transaction: `INVALID`

## 9. Desktop patient-portal walkthrough

Run from the repository root:

```powershell
python -m auth.demo
```

Do not run `python auth\demo.py`; the package-based form is required so that
project imports resolve correctly.

A 780 by 640 security walkthrough window should open. Explain that the demo:

1. Creates an Argon2id hash for the sample patient password.
2. Generates the patient's current TOTP code.
3. Creates a JWT for a successful password and MFA login.
4. Demonstrates patient self-access.
5. Demonstrates an intentionally vulnerable cross-patient access.
6. Demonstrates the secure owner-check result.
7. Demonstrates that a patient cannot perform an admin update.

Click **Run security walkthrough**.

Expected results:

| Check | Expected status |
|---|---|
| Patient sign-in and MFA | Verified |
| Own patient record | Allowed |
| Unprotected cross-patient request | Exposure demonstrated |
| Protected cross-patient request | Blocked |
| Patient attempting record update | Blocked |

The desktop demo deliberately exposes the vulnerable function in one check,
but it does not retrieve or display the private second patient record. This
shows the control gap without printing sensitive sample details.

## 10. Optional Flask API demo

The API has no separate login page or login endpoint. It accepts a JWT issued by
the authentication module.

### Terminal 1 - Start the API

From the repository root:

```powershell
python -m auth.app
```

Keep this terminal open. The server should listen on:

```text
http://127.0.0.1:5000
```

### Terminal 2 - Test missing authentication

```powershell
Invoke-RestMethod `
  -Uri "http://127.0.0.1:5000/api/record/P-10042" `
  -Method Get
```

Expected JSON:

```json
{"error":"Unauthorized"}
```

The missing Bearer header should return HTTP 401.

### Terminal 2 - Create a patient token

Run this command from the repository root:

```powershell
$token = python -c "import pyotp; from auth.auth import USERS, login; from crypto.password_hash import hash_password; u=USERS['patient1']; u['password_hash']=hash_password('PatientPass123!'); s=login('patient1','PatientPass123!',pyotp.TOTP(u['totp_secret']).now()); print(s['access_token'])"
```

This creates a temporary 15-minute token using the same password and TOTP
secret as the desktop demo.

### Terminal 2 - Request the patient's own record

```powershell
Invoke-RestMethod `
  -Uri "http://127.0.0.1:5000/api/record/P-10042" `
  -Headers @{ Authorization = "Bearer $token" } `
  -Method Get
```

Expected fields include `owner: patient1`, `name: Alex Morgan`, and
`diagnosis: Hypertension`.

### Terminal 2 - Request another patient's record

```powershell
Invoke-RestMethod `
  -Uri "http://127.0.0.1:5000/api/record/P-10043" `
  -Headers @{ Authorization = "Bearer $token" } `
  -Method Get
```

Expected JSON:

```json
{"error":"Forbidden"}
```

The secure helper checks both the record ID and record owner, preventing an
IDOR-style cross-owner request.

### Stop the API

Press `Ctrl+C` in Terminal 1.

## 11. Network and DevSecOps presentation

Open:

- [network/firewall-rules.md](network/firewall-rules.md)
- [network/modsecurity.conf](network/modsecurity.conf)
- [network/snort.rules](network/snort.rules)
- [network/ci-security.yml](network/ci-security.yml)

Explain:

- Only HTTPS reaches the DMZ load balancer.
- The DMZ communicates with the application zone through port 8443.
- The application tier communicates with the database zone on port 5432.
- SSH and unrestricted private-network database access are denied.
- ModSecurity blocks SQL injection, XSS, and scanner paths.
- Snort generates alerts for database access, API scanning, and SQL payloads.
- CI/CD compiles the code, runs tests, and audits Python dependencies.

The CI/CD file names `pip-audit` and `unittest`, but tests must be added under
`tests` for the unit-test gate to exercise the project.

## 12. Report demonstration

Available final artifacts are in [report/](report/). Open the final PDF and
briefly show the sections that correspond to live demonstrations:

- Executive summary
- Scope and goals
- DFD and threat model
- Cryptography controls
- Authentication and authorization
- Network controls
- CI/CD security gates
- Conclusions and recommendations

## 13. Speaking notes

Use these short prompts during the presentation:

1. **Problem:** A hospital system protects patients and clinical records.
2. **Architecture:** The DFD separates users, login/API services, and the
   patient database.
3. **Threat model:** STRIDE identifies spoofing, tampering, repudiation,
   information disclosure, denial of service, and privilege escalation.
4. **Encryption:** AES-GCM protects record confidentiality and integrity.
5. **Passwords:** Argon2id makes password guessing expensive.
6. **Transactions:** ECDSA proves that a signed transaction was not modified.
7. **Identity:** Password plus TOTP limits account takeover.
8. **Authorization:** JWT claims, RBAC, and ownership checks limit access.
9. **Network:** Default-deny zones reduce lateral movement and direct database
   exposure.
10. **Operations:** CI/CD and dependency audit provide repeatable security gates.

## 14. Troubleshooting

### Module not found

Run from the repository root and use package form:

```powershell
python -m auth.demo
python -m auth.app
```

Do not use `python auth\demo.py` because the repository root may not be on
Python's import path.

### Tkinter window does not open

1. Run `python -m auth.demo` in a visible PowerShell terminal.
2. Make sure the Python installation includes Tkinter.
3. On a restricted desktop environment, show the terminal or API equivalent.

### Flask port is already in use

Change to port 5001 by running Flask with a temporary override:

```powershell
python -c "from auth.app import app; app.run(host='127.0.0.1', port=5001, debug=False)"
```

Use port `5001` for all API URLs and keep the same Bearer-token value.

### PowerShell activation is blocked

Use the direct environment interpreter:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe crypto\demo.py
.\.venv\Scripts\python.exe -m auth.demo
```

### API returns 401

The Bearer token is missing, malformed, expired, or signed incorrectly.
Generate a new token and retry within 15 minutes.

### API returns 403

The token is valid, but the requested record belongs to another patient.
This is the expected IDOR protection result.
