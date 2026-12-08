# Caderno de Laboratório - Etapa 03: Certificados (Servidor e Cliente mTLS)

## 1. Identificação

- **Etapa:** 03 — Certificados (Servidor e Cliente mTLS — ECDSA P-256)
- **Data:** 08/12/2026
- **Horário:** 17:24
- **Autor:** Mateus de Souza Arruda (Pessoa A — Trilha A)
- **Disciplina:** Segurança de Sistemas de Computação (IFMT)
- **Professor:** Ruy de Oliveira
- **Ficha Designada:** **Ficha 04**

---

## 2. Hipótese (escrita antes da execução)

Ao gerar chaves ECDSA P-256 (`prime256v1`) isoladas para o servidor (`ca/server/private/`) e para o cliente administrador (`ca/client/private/`), submetendo apenas suas respectivas CSRs para assinatura pela CA Intermediária (`pathlen:0`) com `copy_extensions = none` e perfis dedicados (`server_cert` por **60 dias** com `serverAuth` e SANs `docs.cartorio-norte.lab`, `docs-int.cartorio-norte.lab` e IPv6 `fd00::20`; `client_cert` por **14 dias** com `clientAuth` exportado em PKCS#12 com senha):
1. A CSR do servidor conterá os 3 SANs da Ficha 04 e o certificado emitido terá validade exata de 60 dias, `CA:FALSE`, `Digital Signature` e `TLS Web Server Authentication`.
2. O certificado do cliente terá validade exata de 14 dias, `CA:FALSE`, `Digital Signature` e `TLS Web Client Authentication`, e o pacote `.p12` abrirá somente mediante senha.
3. O arquivo de cadeia (`server.chain.pem` = folha do servidor + intermediária, sem a raiz) e ambos os certificados folha serão validados com retorno `OK` pelo `openssl verify` contra `ca/root/public/ca.cert.pem`, mantendo zero chaves privadas ou `.p12` versionados no Git.

---

## 3. Item 1 — Certificado do Servidor (ECDSA P-256, 60 dias, SANs e `serverAuth`)

### 3.1. Comandos Executados

```bash
git checkout -b etapa-03
touch ca/intermediate/index.txt
echo 1000 > ca/intermediate/serial
mkdir -p ca/server/{private,csr}
chmod 700 ca/server/private

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
  -out ca/server/private/server.key.pem
chmod 400 ca/server/private/server.key.pem

openssl req -new -sha256 \
  -key ca/server/private/server.key.pem \
  -subj "/C=BR/ST=MT/L=Cuiaba/O=Cartorio Norte/OU=Servidor Web/CN=docs.cartorio-norte.lab" \
  -addext "subjectAltName=DNS:docs.cartorio-norte.lab,DNS:docs-int.cartorio-norte.lab,IP:fd00::20" \
  -out ca/server/csr/server.csr.pem

openssl req -noout -text -in ca/server/csr/server.csr.pem

openssl ca -config ca/intermediate/openssl.cnf \
  -extensions server_cert -days 60 -notext -md sha256 \
  -in ca/server/csr/server.csr.pem \
  -out ca/intermediate/public/server.cert.pem
chmod 444 ca/intermediate/public/server.cert.pem

stat -c '%a %n' ca/server/private/server.key.pem ca/intermediate/public/server.cert.pem
openssl x509 -noout -text -in ca/intermediate/public/server.cert.pem
diff <(openssl pkey -in ca/server/private/server.key.pem -pubout) <(openssl x509 -in ca/intermediate/public/server.cert.pem -pubkey -noout)
openssl verify -CAfile ca/root/public/ca.cert.pem -untrusted ca/intermediate/public/intermediate.cert.pem ca/intermediate/public/server.cert.pem
```

### 3.2. Evidência

#### CSR do Servidor (SANs presentes no pedido)

```text
400 ca/server/private/server.key.pem
Certificate Request:
    Data:
        Version: 1 (0x0)
        Subject: C=BR, ST=MT, L=Cuiaba, O=Cartorio Norte, OU=Servidor Web, CN=docs.cartorio-norte.lab
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
                ASN1 OID: prime256v1
                NIST CURVE: P-256
        Attributes:
            Requested Extensions:
                X509v3 Subject Alternative Name: 
                    DNS:docs.cartorio-norte.lab, DNS:docs-int.cartorio-norte.lab, IP Address:FD00:0:0:0:0:0:0:20
    Signature Algorithm: ecdsa-with-SHA256
```

#### Certificado Emitido e Validação da Cadeia

```text
444 ca/intermediate/public/server.cert.pem
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number: 4096 (0x1000)
        Signature Algorithm: ecdsa-with-SHA256
        Issuer: C=BR, ST=MT, O=Cartorio Norte, OU=PKI, CN=Cartorio Norte Intermediate CA
        Validity
            Not Before: Dec  8 21:30:28 2026 GMT
            Not After : Feb  6 21:30:28 2027 GMT
        Subject: C=BR, ST=MT, L=Cuiaba, O=Cartorio Norte, OU=Servidor Web, CN=docs.cartorio-norte.lab
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
                pub:
                    04:51:e5:e2:ae:d9:e2:ec:46:0e:f5:25:4b:0f:81:
                    5d:aa:8e:49:2a:9d:36:a1:0c:a1:86:92:a5:10:07:
                    71:42:f0:88:10:d9:be:9c:7d:45:1d:40:a8:1d:37:
                    07:3a:7c:28:69:61:3b:f0:23:c2:08:d1:31:4a:d4:
                    cf:00:13:d5:62
                ASN1 OID: prime256v1
                NIST CURVE: P-256
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:FALSE
            X509v3 Subject Key Identifier: 
                69:DE:11:81:D0:46:B2:96:9E:BD:CB:56:09:A2:99:1D:56:58:5D:64
            X509v3 Authority Key Identifier: 
                keyid:EB:BF:54:8E:ED:1E:27:BA:04:1F:DB:CB:EC:84:D0:2F:11:75:95:6A
                DirName:/C=BR/ST=MT/L=Cuiaba/O=Cartorio Norte/OU=PKI/CN=Cartorio Norte Root CA
                serial:10:00
            X509v3 Key Usage: critical
                Digital Signature
            X509v3 Extended Key Usage: 
                TLS Web Server Authentication
            X509v3 Subject Alternative Name: 
                DNS:docs.cartorio-norte.lab, DNS:docs-int.cartorio-norte.lab, IP Address:FD00:0:0:0:0:0:0:20
    Signature Algorithm: ecdsa-with-SHA256
    Signature Value:
        30:44:02:20:3e:51:f5:d6:da:2a:0d:70:1e:15:32:39:a3:ea:
        9f:6a:bf:5f:ec:5f:7b:1f:43:a4:86:23:5b:69:bb:7e:e6:f3:
        02:20:6d:b6:41:72:52:ae:bd:ad:fe:b9:b8:f3:3a:69:80:c0:
        81:58:2a:d3:9f:5f:d9:a6:54:5d:d3:66:95:98:6c:33
PUBKEY MATCH: OK
ca/intermediate/public/server.cert.pem: OK
```

---

## 4. Item 2 — Certificado de Cliente mTLS (ECDSA P-256, 14 dias, `clientAuth`, PKCS#12)

### 4.1. Comandos Executados

```bash
mkdir -p ca/client/{private,csr}
chmod 700 ca/client/private

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
  -out ca/client/private/admin.key.pem
chmod 400 ca/client/private/admin.key.pem

openssl req -new -sha256 \
  -key ca/client/private/admin.key.pem \
  -subj "/C=BR/ST=MT/L=Cuiaba/O=Cartorio Norte/OU=Administracao/CN=admin.docs.cartorio-norte.lab" \
  -out ca/client/csr/admin.csr.pem

openssl ca -config ca/intermediate/openssl.cnf \
  -extensions client_cert -days 14 -notext -md sha256 \
  -in ca/client/csr/admin.csr.pem \
  -out ca/intermediate/public/admin.cert.pem
chmod 444 ca/intermediate/public/admin.cert.pem

openssl pkcs12 -export \
  -inkey ca/client/private/admin.key.pem \
  -in ca/intermediate/public/admin.cert.pem \
  -certfile ca/intermediate/public/intermediate.cert.pem \
  -name "Admin Cartorio Norte (mTLS)" \
  -out ca/client/private/admin.p12
chmod 400 ca/client/private/admin.p12

stat -c '%a %n' ca/client/private/admin.key.pem ca/client/private/admin.p12 ca/intermediate/public/admin.cert.pem
openssl pkcs12 -info -nokeys -noout -in ca/client/private/admin.p12
openssl x509 -noout -text -in ca/intermediate/public/admin.cert.pem
diff <(openssl pkey -in ca/client/private/admin.key.pem -pubout) <(openssl x509 -in ca/intermediate/public/admin.cert.pem -pubkey -noout)
openssl verify -CAfile ca/root/public/ca.cert.pem -untrusted ca/intermediate/public/intermediate.cert.pem ca/intermediate/public/admin.cert.pem
```

### 4.2. Evidência

#### Pacote PKCS#12 (`.p12`) Protegido por Senha

```text
400 ca/client/private/admin.key.pem
400 ca/client/private/admin.p12
Enter Import Password: [REDACTED]
MAC: sha256, Iteration 2048
MAC length: 32, salt length: 8
PKCS7 Encrypted data: PBES2, PBKDF2, AES-256-CBC, Iteration 2048, PRF hmacWithSHA256
Certificate bag
Certificate bag
PKCS7 Data
Shrouded Keybag: PBES2, PBKDF2, AES-256-CBC, Iteration 2048, PRF hmacWithSHA256
```

#### Certificado de Cliente Emitido e Validação da Cadeia

```text
444 ca/intermediate/public/admin.cert.pem
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number: 4097 (0x1001)
        Signature Algorithm: ecdsa-with-SHA256
        Issuer: C=BR, ST=MT, O=Cartorio Norte, OU=PKI, CN=Cartorio Norte Intermediate CA
        Validity
            Not Before: Dec  8 21:41:42 2026 GMT
            Not After : Dec 22 21:41:42 2026 GMT
        Subject: C=BR, ST=MT, L=Cuiaba, O=Cartorio Norte, OU=Administracao, CN=admin.docs.cartorio-norte.lab
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
                pub:
                    04:85:e9:ce:05:46:dc:cf:6f:32:07:a7:bc:0d:53:
                    25:1d:b2:03:4d:fd:e0:71:c6:b9:7d:4c:3b:62:ad:
                    ca:3c:91:4d:ad:61:f6:71:15:ab:39:b5:85:15:00:
                    8f:54:54:3d:22:f9:82:e6:88:de:d5:81:8d:25:d3:
                    f5:b9:a9:07:44
                ASN1 OID: prime256v1
                NIST CURVE: P-256
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:FALSE
            X509v3 Subject Key Identifier: 
                AF:92:BB:42:22:8D:0D:79:92:8E:C2:4C:9D:7A:09:6E:1B:EB:E6:39
            X509v3 Authority Key Identifier: 
                keyid:EB:BF:54:8E:ED:1E:27:BA:04:1F:DB:CB:EC:84:D0:2F:11:75:95:6A
                DirName:/C=BR/ST=MT/L=Cuiaba/O=Cartorio Norte/OU=PKI/CN=Cartorio Norte Root CA
                serial:10:00
            X509v3 Key Usage: critical
                Digital Signature
            X509v3 Extended Key Usage: 
                TLS Web Client Authentication
    Signature Algorithm: ecdsa-with-SHA256
    Signature Value:
        30:46:02:21:00:df:99:be:65:fb:24:c2:5c:5f:89:cb:12:91:
        9a:4c:42:5f:ef:bd:2d:e3:fd:50:7f:96:73:3d:0a:d7:fa:09:
        6c:02:21:00:a6:44:79:24:20:c2:90:5d:96:16:b9:da:09:ca:
        f6:e2:ac:ad:8c:57:41:c6:ec:16:71:2f:e4:48:69:57:7e:b2
CLIENT PUBKEY MATCH: OK
ca/intermediate/public/admin.cert.pem: OK
```

---

## 5. Item 3 — Arquivo de Cadeia do Servidor (`servidor + intermediária`) e Verificação

### 5.1. Comandos Executados

```bash
cat ca/intermediate/public/server.cert.pem ca/intermediate/public/intermediate.cert.pem \
  > ca/intermediate/public/server.chain.pem
chmod 444 ca/intermediate/public/server.chain.pem

stat -c '%a %n' ca/intermediate/public/server.chain.pem
grep -c 'BEGIN CERTIFICATE' ca/intermediate/public/server.chain.pem
openssl crl2pkcs7 -nocrl -certfile ca/intermediate/public/server.chain.pem | openssl pkcs7 -print_certs -noout
openssl verify -CAfile ca/root/public/ca.cert.pem -untrusted ca/intermediate/public/intermediate.cert.pem ca/intermediate/public/server.cert.pem
openssl verify -CAfile ca/root/public/ca.cert.pem -untrusted ca/intermediate/public/server.chain.pem ca/intermediate/public/server.chain.pem
openssl verify -CAfile ca/root/public/ca.cert.pem -untrusted ca/intermediate/public/intermediate.cert.pem ca/intermediate/public/admin.cert.pem
```

### 5.2. Evidência

```text
444 ca/intermediate/public/server.chain.pem
CERT COUNT: 2
--- Chain order ---
subject=C=BR, ST=MT, L=Cuiaba, O=Cartorio Norte, OU=Servidor Web, CN=docs.cartorio-norte.lab
issuer=C=BR, ST=MT, O=Cartorio Norte, OU=PKI, CN=Cartorio Norte Intermediate CA

subject=C=BR, ST=MT, O=Cartorio Norte, OU=PKI, CN=Cartorio Norte Intermediate CA
issuer=C=BR, ST=MT, L=Cuiaba, O=Cartorio Norte, OU=PKI, CN=Cartorio Norte Root CA

--- Verify ---
ca/intermediate/public/server.cert.pem: OK
ca/intermediate/public/server.chain.pem: OK
ca/intermediate/public/admin.cert.pem: OK
```

---

## 6. Conclusão Técnica

A hipótese inicial foi integralmente confirmada:
1. **Certificado do Servidor (`server.cert.pem`):** Emitido pela CA Intermediária com **ECDSA P-256** (`prime256v1`), assinatura `ecdsa-with-SHA256`, validade exata de **60 dias** (`08/12/2026` a `06/02/2027`), `CA:FALSE`, `Digital Signature` (sem `keyEncipherment`, conforme RFC 5280/8446 para ECDSA), `TLS Web Server Authentication` (`serverAuth`) e os 3 SANs exatos da Ficha 04 (`DNS:docs.cartorio-norte.lab`, `DNS:docs-int.cartorio-norte.lab`, `IP Address:FD00:0:0:0:0:0:0:20`).
2. **Certificado de Cliente mTLS (`admin.cert.pem` e `admin.p12`):** Chave **ECDSA P-256** gerada localmente na pasta isolada do cliente (`ca/client/private/`), submetendo apenas a CSR à CA Intermediária. Certificado emitido com validade exata de **14 dias** (`08/12/2026` a `22/12/2026`), `CA:FALSE`, `Digital Signature`, `TLS Web Client Authentication` (`clientAuth`) e exportado em PKCS#12 (`admin.p12`, `chmod 400`) protegido por senha (PBES2/PBKDF2/AES-256-CBC/HMAC-SHA-256).
3. **Arquivo de Cadeia (`server.chain.pem`) e Verificação:** Contém exatamente 2 certificados na ordem correta exigida pelo TLS 1.3 (folha do servidor seguida pela intermediária, sem a CA Raiz). O `openssl verify` validou `server.cert.pem`, `server.chain.pem` e `admin.cert.pem` com retorno `OK` contra `ca/root/public/ca.cert.pem`, com correspondência matemática confirmada entre chaves privadas e certificados e zero segredos versionados no Git.
4. **Critério de Verificação da Etapa 3:** Atendido integralmente (*"openssl verify aceita a cadeia; os SANs conferem com a ficha"*), habilitando o avanço para a **Etapa 4 (CRL — Lista de Certificados Revogados)**.



