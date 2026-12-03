# Firewall and Network Controls

## Cisco ASA rule mapping

| Rule | Source | Destination | Service | Action | DFD reason |
|---|---|---|---|---|---|
| FW-10 | outside | DMZ LB VIP | TCP 443 | Permit | F1/F2/F3 HTTPS |
| FW-20 | outside | any private | any | Deny | Prevent external database access |
| FW-30 | DMZ | application 10.20.20.0/24 | TCP 8443 | Permit | TLS API proxy |
| FW-40 | application | data 10.30.30.0/24 | TCP 5432 | Permit | DFD patient_records only |
| FW-50 | application | data 10.30.30.0/24 | TCP 22/other | Deny | No SSH/database management from app |
| FW-99 | any | any | any | Deny | Default deny |

Example Cisco ASA syntax:

```text
object network hpms_lb
 host 10.10.10.10
object network hpms_api
 host 10.20.20.10
object network hpms_db
 host 10.30.30.10

access-list OUTSIDE-IN extended permit tcp any object hpms_lb eq 443
access-list OUTSIDE-IN extended deny ip any object hpms_db
access-list DMZ-IN extended permit tcp object hpms_lb object hpms_api eq 8443
access-list APP-IN extended permit tcp object hpms_api object hpms_db eq 5432
access-list APP-IN extended deny ip object hpms_api object hpms_db
access-group OUTSIDE-IN in interface outside
access-group DMZ-IN in interface dmz
access-group APP-IN in interface app
nat (dmz,outside) source static hpms_lb hpms_lb
```
