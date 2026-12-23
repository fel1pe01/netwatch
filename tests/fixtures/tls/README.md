# Test PKI (tests only)

Self-signed CA and two leaf certificates used by the TLS tests (API server over
HTTPS, mTLS, HTTPS synthetic checks with `ca_file`). The private keys are not
secrets: they protect nothing and must never be used outside the tests.

| File | What |
|---|---|
| `ca.pem`, `ca.key` | CA `CN=Netwatch Test CA` (P-256, valid until 2126) |
| `server.pem`, `server.key` | `CN=localhost`, SAN `DNS:localhost`, `IP:127.0.0.1`, EKU `serverAuth` |
| `client.pem`, `client.key` | `CN=netwatch-test-client`, EKU `clientAuth` (mTLS tests) |

Regenerate (from this directory):

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout ca.key -out ca.pem \
  -days 36500 -subj "/CN=Netwatch Test CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout server.key -out server.csr -subj "/CN=localhost"
printf "subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n" > server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.pem -days 36500 -extfile server.ext
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout client.key -out client.csr -subj "/CN=netwatch-test-client"
printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n" > client.ext
openssl x509 -req -in client.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out client.pem -days 36500 -extfile client.ext
rm -f server.csr client.csr server.ext client.ext ca.srl
```
