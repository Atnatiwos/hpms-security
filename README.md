# HPMS Enterprise Security Architecture

This repository contains a cohesive implementation of the hospital patient management system mini-project:

- `architecture/`: Five Whys, scope, SWOT, DFD, and STRIDE threat model
- `crypto/`: AES-256-GCM, TLS 1.3, Argon2id, and ECDSA implementations
- `auth/`: Login, TOTP MFA, JWT HS256, RBAC, and IDOR demonstration
- `network/`: Zone topology, firewall/WAF/IDS rules, and CI/CD security pipeline
- `report/`: Report source and generated PDF

## Quick demo

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe crypto\demo.py
.\.venv\Scripts\python.exe -m auth.demo
```

Run authentication commands from the repository root with `-m auth.demo`. Running
`python auth\demo.py` directly does not add the repository root to Python's import
path, so imports such as `crypto.password_hash` will fail.

To start the demo API:

```powershell
.\.venv\Scripts\python.exe -m auth.app
```

## DFD continuity

The architecture DFD identifies the patient record database, login API, profile API, and update transaction. The crypto implementations protect those exact assets and flows. The authentication service consumes the Argon2id and ECDSA foundations and protects the DFD endpoints. Network controls place the web tier in a DMZ, application tier in an application zone, and database in a data zone.
