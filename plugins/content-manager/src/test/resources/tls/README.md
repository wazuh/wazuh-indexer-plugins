# TLS fixtures

Self-signed server keystores for `CtiHttpClientsTests`, which starts a loopback HTTPS server
with one of them and makes the CTI clients trust that certificate alone:

| File | Issued for | Expected outcome |
|------|-----------|------------------|
| `server-loopback.p12` | `127.0.0.1` (and `localhost`) | accepted |
| `server-other-host.p12` | `other-domain.example` | rejected: the certificate is trusted, but not for the host |

Both hold a `server` entry protected with `changeit`, valid for 100 years. Regenerate them with
the JDK's `keytool`:

```bash
keytool -genkeypair -alias server -keyalg EC -groupname secp256r1 -sigalg SHA256withECDSA \
  -dname CN=127.0.0.1 -ext san=ip:127.0.0.1,dns:localhost -validity 36500 \
  -storetype PKCS12 -keystore server-loopback.p12 -storepass changeit
keytool -genkeypair -alias server -keyalg EC -groupname secp256r1 -sigalg SHA256withECDSA \
  -dname CN=other-domain.example -ext san=dns:other-domain.example -validity 36500 \
  -storetype PKCS12 -keystore server-other-host.p12 -storepass changeit
```
