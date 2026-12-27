# Test PKI (tests only)

Self-signed CA and three leaf certificates used by the TLS tests (API server over
HTTPS, mTLS, HTTPS and TLS synthetic checks with `ca_file`). The private keys are not
secrets: they protect nothing and must never be used outside the tests.

| File | What |
|---|---|
| `ca.pem`, `ca.key` | CA `CN=Netwatch Test CA` (P-256, valid until 2126) |
| `server.pem`, `server.key` | `CN=localhost`, SAN `DNS:localhost`, `IP:127.0.0.1`, EKU `serverAuth` |
| `server-sec1.key` | The key of `server.pem` again, in the format SEC1 and after the name of its curve |
| `rsa-pkcs1.key` | An RSA key in the format PKCS#1, of no certificate |
| `client.pem`, `client.key` | `CN=netwatch-test-client`, EKU `clientAuth` (mTLS tests) |
| `wildcard.pem`, `wildcard.key` | `CN=*.netwatch.test`, SAN `DNS:*.netwatch.test`, EKU `serverAuth` (TLS check name verification) |

Regenerate (from this directory):

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout ca.key -out ca.pem \
  -days 36500 -subj "/CN=Netwatch Test CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout server.key -out server.csr -subj "/CN=localhost"
printf "subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n" > server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.pem -days 36500 -extfile server.ext
{ openssl ecparam -name prime256v1; openssl ec -in server.key; } > server-sec1.key
openssl genrsa -traditional 2048 > rsa-pkcs1.key
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout client.key -out client.csr -subj "/CN=netwatch-test-client"
printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n" > client.ext
openssl x509 -req -in client.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out client.pem -days 36500 -extfile client.ext
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout wildcard.key -out wildcard.csr -subj "/CN=*.netwatch.test"
printf "subjectAltName=DNS:*.netwatch.test\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n" > wildcard.ext
openssl x509 -req -in wildcard.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out wildcard.pem -days 36500 -extfile wildcard.ext
rm -f server.csr client.csr wildcard.csr server.ext client.ext wildcard.ext ca.srl
```
