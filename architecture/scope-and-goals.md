# HPMS Scope and Security Goals

## Business goal

Enable clinicians to safely access and update accurate patient information so care is timely and reliable.

## Five Whys

1. Why is secure patient access needed? Incorrect or unauthorized access can cause unsafe care.
2. Why can incorrect access occur? Sensitive records move through login, view, and update workflows.
3. Why are these workflows exposed? Authentication, authorization, transport, and storage controls may be weak.
4. Why can controls be weak? The system spans an external user boundary, application tier, and database tier.
5. Why must controls be explicit? Trust boundaries require independently enforced safeguards.

Derived security goals:

1. **Confidentiality:** protect patient identity and clinical data at rest and in transit.
2. **Integrity:** prevent tampering and unauthorized changes to clinical records and transactions.
3. **Accountability:** authenticate users, enforce least privilege, and produce non-repudiable audit evidence.

## Scope

**In scope:** patient login; patient and clinician profile viewing; clinical record view and update; user credential storage; administrative role assignment; API gateway; WAF; application and database zones; audit logging.

**Out of scope:** insurance adjudication, laboratory equipment firmware, hospital-wide ERP, third-party payment processing, and physical security of hospital buildings. Payment processing is delegated to Stripe.

## SWOT

| Internal strengths | Internal weaknesses |
|---|---|
| Small, understandable three-tier design | No legacy network segmentation |
| Sensitive data identified in the DFD | Limited security operations staffing |
| Python implementation is easy to test | Centralized database could become a high-value target |

| External opportunities | External threats |
|---|---|
| Managed MFA and secrets services | Credential stuffing and phishing |
| Cloud firewall, WAF, and SIEM integration | SQL injection and IDOR/API abuse |
| Automated dependency and container scanning | Insider misuse and ransomware |
