# TLS 1.3 API Configuration

The login, record view, and record update API is reachable only through the HTTPS load balancer in the DMZ.

```text
TLS protocol: TLS 1.3
Cipher suites: TLS_AES_256_GCM_SHA384, TLS_AES_128_GCM_SHA256
Certificate: RSA or ECDSA P-256/P-384 signed certificate
Minimum TLS: 1.3
HSTS: max-age=31536000; includeSubDomains
Client certificate: optional mTLS for hospital internal service clients
```

Python HTTPS demo configuration:

```python
import ssl

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_3
context.load_cert_chain("server.crt", "server.key")
# server_socket = ssl.wrap_socket(..., ssl_context=context)
```
