# HPMS Enterprise Security Architecture

This repository contains a cohesive implementation of the hospital patient management system mini-project:

- `architecture/`: Five Whys, scope, SWOT, DFD, and STRIDE threat model
- `crypto/`: AES-256-GCM, TLS 1.3, Argon2id, and ECDSA implementations
- `auth/`: Login, TOTP MFA, JWT HS256, RBAC, and IDOR demonstration
- `network/`: Zone topology, firewall/WAF/IDS rules, and CI/CD security pipeline
- `report/`: Report source and generated PDF

## Presentation demo

For a complete setup, run-order, talking points, expected output, API testing,
troubleshooting, and presentation checklist, see
[DEMO_PRESENTATION.md](DEMO_PRESENTATION.md).

Quick start from the repository root on Windows:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

# Cryptography demonstration
python crypto\demo.py

# Desktop patient-portal security walkthrough
python -m auth.demo

# Flask API demonstration
python -m auth.app
```

Always run authentication commands from the repository root. Running
`python auth\demo.py` directly can fail because the repository root is not added
to Python's import path.

## DFD continuity

The architecture DFD identifies the patient record database, login API, profile API, and update transaction. The crypto implementations protect those exact assets and flows. The authentication service consumes the Argon2id and ECDSA foundations and protects the DFD endpoints. Network controls place the web tier in a DMZ, application tier in an application zone, and database in a data zone.
