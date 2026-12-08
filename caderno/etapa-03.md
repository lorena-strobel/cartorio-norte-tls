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

