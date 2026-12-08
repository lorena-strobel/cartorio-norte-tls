# Caderno de Laboratório - Etapa 02: Autoridade Certificadora (CA Raiz e Intermediária)

## 1. Identificação

- **Etapa:** 02 — CA (Raiz e Intermediária — ECDSA P-256)
- **Data:** 08/12/2026
- **Horário:** 16:10
- **Autor:** Mateus de Souza Arruda (Pessoa A — Trilha A)
- **Disciplina:** Segurança de Sistemas de Computação (IFMT)
- **Professor:** Ruy de Oliveira
- **Ficha Designada:** **Ficha 04**

---

## 2. Hipótese (escrita antes da execução)

Ao gerar uma CA Raiz em curva elíptica ECDSA P-256 (`prime256v1`) com chave protegida por senha (AES-256-CBC) e certificado autoassinado de 8 anos (`2922` dias) contendo as extensões críticas `CA:TRUE`, `keyCertSign` e `cRLSign`, e utilizá-la para assinar uma CA Intermediária ECDSA P-256 de 4 anos (`1461` dias) com `CA:TRUE, pathlen:0`, estabeleceremos uma cadeia de confiança em dois níveis aderente à RFC 5280 e à Ficha 04. Com isso:
1. `openssl x509 -noout -text` exibirá exatamente as curvas, validades e extensões críticas esperadas em ambos os certificados.
2. `openssl verify -CAfile ca/root/public/ca.cert.pem ca/intermediate/public/intermediate.cert.pem` validará a Intermediária com retorno `OK`.
3. O isolamento posterior da chave privada da Raiz fora do repositório (`../cartorio-norte-root-ca-offline/ca.key.pem`, permissões `700`/`400`) não impedirá a verificação da cadeia e garantirá que a chave Raiz permaneça offline e ausente de `servidor/` e do Git.

---

## 3. Item 1 — Chave Privada da CA Raiz (ECDSA P-256 protegida por senha)

### 3.1. Comandos Executados

```bash
git checkout -b etapa-02
mkdir -p ca/root/{private,public,newcerts,crl}
chmod 700 ca/root/private
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -aes-256-cbc -out ca/root/private/ca.key.pem
chmod 400 ca/root/private/ca.key.pem
head -n 1 ca/root/private/ca.key.pem && stat -c '%a %n' ca/root/private/ca.key.pem && openssl pkey -in ca/root/private/ca.key.pem -noout -text_pub
```

### 3.2. Evidência

```text
-----BEGIN ENCRYPTED PRIVATE KEY-----
400 ca/root/private/ca.key.pem
Enter pass phrase for ca/root/private/ca.key.pem: [REDACTED]
Public-Key: (256 bit)
pub:
    04:99:fb:b1:78:ef:6b:44:8f:c7:3c:e8:dc:2c:93:
    a8:5b:f6:ea:80:92:17:47:7a:fc:70:a5:62:80:67:
    37:68:d9:da:31:d0:67:e5:7e:e3:de:6a:12:f7:2e:
    dd:68:14:c6:15:09:1a:5c:6c:51:77:64:a6:ad:27:
    9b:1a:58:a7:d1
ASN1 OID: prime256v1
NIST CURVE: P-256
```

*(Observação: a chave privada permanece cifrada com AES-256-CBC, permissão `400` em `ca/root/private/`, fora do rastreamento Git pelo `.gitignore`; apenas a chave pública e os metadados da curva foram inspecionados via `-text_pub`.)*

---

## 4. Item 2 — Certificado Autoassinado da CA Raiz (8 anos, `CA:TRUE`, `keyCertSign`, `cRLSign`)

### 4.1. Comandos Executados

```bash
openssl req -config ca/root/openssl.cnf \
  -key ca/root/private/ca.key.pem \
  -new -x509 -days 2922 -sha256 -extensions v3_ca \
  -out ca/root/public/ca.cert.pem
chmod 444 ca/root/public/ca.cert.pem
stat -c '%a %n' ca/root/public/ca.cert.pem
openssl x509 -noout -text -in ca/root/public/ca.cert.pem
```

### 4.2. Evidência

```text
444 ca/root/public/ca.cert.pem
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number:
            72:8b:b6:f7:4f:74:64:03:00:b6:01:c5:ec:dc:5a:00:87:5f:56:f6
        Signature Algorithm: ecdsa-with-SHA256
        Issuer: C=BR, ST=MT, L=Cuiaba, O=Cartorio Norte, OU=PKI, CN=Cartorio Norte Root CA
        Validity
            Not Before: Dec  8 20:29:51 2026 GMT
            Not After : Dec  8 20:29:51 2034 GMT
        Subject: C=BR, ST=MT, L=Cuiaba, O=Cartorio Norte, OU=PKI, CN=Cartorio Norte Root CA
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
                pub:
                    04:99:fb:b1:78:ef:6b:44:8f:c7:3c:e8:dc:2c:93:
                    a8:5b:f6:ea:80:92:17:47:7a:fc:70:a5:62:80:67:
                    37:68:d9:da:31:d0:67:e5:7e:e3:de:6a:12:f7:2e:
                    dd:68:14:c6:15:09:1a:5c:6c:51:77:64:a6:ad:27:
                    9b:1a:58:a7:d1
                ASN1 OID: prime256v1
                NIST CURVE: P-256
        X509v3 extensions:
            X509v3 Subject Key Identifier: 
                F6:05:96:C2:1F:39:9D:50:A3:23:69:0D:2E:9C:3A:FF:7C:46:BF:67
            X509v3 Authority Key Identifier: 
                F6:05:96:C2:1F:39:9D:50:A3:23:69:0D:2E:9C:3A:FF:7C:46:BF:67
            X509v3 Basic Constraints: critical
                CA:TRUE
            X509v3 Key Usage: critical
                Certificate Sign, CRL Sign
    Signature Algorithm: ecdsa-with-SHA256
    Signature Value:
        30:45:02:20:4f:50:63:b3:0b:3e:84:63:f1:d9:ad:c3:13:b0:
        83:6d:70:37:dd:de:65:8d:c5:80:8b:1e:6d:4e:46:72:1d:42:
        02:21:00:91:91:e2:93:ef:96:a0:d5:48:00:20:6c:d7:bb:17:
        d1:6e:9e:af:e1:37:95:e4:8e:c4:f0:24:19:17:00:c5:6a
```

---

## 5. Item 3 — CA Intermediária (ECDSA P-256, 4 anos, `CA:TRUE, pathlen:0`)

### 5.1. Comandos Executados

```bash
touch ca/root/index.txt
echo 1000 > ca/root/serial
mkdir -p ca/intermediate/{private,public,csr,newcerts,crl}
chmod 700 ca/intermediate/private

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -aes-256-cbc \
  -out ca/intermediate/private/intermediate.key.pem
chmod 400 ca/intermediate/private/intermediate.key.pem

openssl req -config ca/intermediate/openssl.cnf -new -sha256 \
  -key ca/intermediate/private/intermediate.key.pem \
  -out ca/intermediate/csr/intermediate.csr.pem

openssl ca -config ca/root/openssl.cnf -extensions v3_intermediate_ca \
  -days 1461 -notext -md sha256 \
  -in ca/intermediate/csr/intermediate.csr.pem \
  -out ca/intermediate/public/intermediate.cert.pem
chmod 444 ca/intermediate/public/intermediate.cert.pem

stat -c '%a %n' ca/intermediate/private/intermediate.key.pem ca/intermediate/public/intermediate.cert.pem
head -n 1 ca/intermediate/private/intermediate.key.pem
openssl x509 -noout -text -in ca/intermediate/public/intermediate.cert.pem
openssl verify -CAfile ca/root/public/ca.cert.pem ca/intermediate/public/intermediate.cert.pem
```

### 5.2. Evidência

```text
400 ca/intermediate/private/intermediate.key.pem
444 ca/intermediate/public/intermediate.cert.pem
-----BEGIN ENCRYPTED PRIVATE KEY-----
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number: 4096 (0x1000)
        Signature Algorithm: ecdsa-with-SHA256
        Issuer: C=BR, ST=MT, L=Cuiaba, O=Cartorio Norte, OU=PKI, CN=Cartorio Norte Root CA
        Validity
            Not Before: Dec  8 20:38:19 2026 GMT
            Not After : Dec  8 20:38:19 2030 GMT
        Subject: C=BR, ST=MT, O=Cartorio Norte, OU=PKI, CN=Cartorio Norte Intermediate CA
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
                pub:
                    04:60:55:05:c4:89:82:3e:a8:6e:74:d5:4d:9e:cd:
                    0f:a5:e7:fd:1a:f7:86:19:09:0d:58:fb:c4:20:3e:
                    28:e2:d4:bf:13:5e:89:f3:cf:f6:d4:22:1f:fe:ab:
                    bf:b3:b1:83:49:3e:63:7d:45:36:c3:03:10:7f:fe:
                    f5:ec:a7:07:ba
                ASN1 OID: prime256v1
                NIST CURVE: P-256
        X509v3 extensions:
            X509v3 Subject Key Identifier: 
                EB:BF:54:8E:ED:1E:27:BA:04:1F:DB:CB:EC:84:D0:2F:11:75:95:6A
            X509v3 Authority Key Identifier: 
                F6:05:96:C2:1F:39:9D:50:A3:23:69:0D:2E:9C:3A:FF:7C:46:BF:67
            X509v3 Basic Constraints: critical
                CA:TRUE, pathlen:0
            X509v3 Key Usage: critical
                Certificate Sign, CRL Sign
    Signature Algorithm: ecdsa-with-SHA256
    Signature Value:
        30:44:02:20:54:02:3b:25:e4:0a:77:0b:d4:45:10:c8:50:d9:
        14:96:72:e6:a5:0e:f3:8c:3b:1f:43:00:e7:d2:e4:e0:74:ce:
        02:20:33:d9:3e:aa:11:fb:f8:eb:ae:58:d0:d9:30:f1:9b:93:
        d4:5f:72:6c:15:6c:8b:e2:ed:5e:b3:6b:9a:e1:68:77
ca/intermediate/public/intermediate.cert.pem: OK
```

---

## 6. Item 4 — Isolamento Offline da Chave Privada da CA Raiz

### 6.1. Comandos Executados

```bash
mkdir -p ../cartorio-norte-root-ca-offline
chmod 700 ../cartorio-norte-root-ca-offline
mv ca/root/private/ca.key.pem ../cartorio-norte-root-ca-offline/ca.key.pem
chmod 400 ../cartorio-norte-root-ca-offline/ca.key.pem

stat -c '%a %n' ../cartorio-norte-root-ca-offline ../cartorio-norte-root-ca-offline/ca.key.pem
find servidor/ ca/ -name "*ca.key*"
openssl verify -CAfile ca/root/public/ca.cert.pem ca/intermediate/public/intermediate.cert.pem
git ls-files
```

### 6.2. Evidência

```text
700 ../cartorio-norte-root-ca-offline
400 ../cartorio-norte-root-ca-offline/ca.key.pem
--- find ca.key in repo ---
(Retorno vazio - chave da CA Raiz ausente de servidor/ e ca/)
--- openssl verify ---
ca/intermediate/public/intermediate.cert.pem: OK
--- git ls-files audit ---
.gitignore
README.md
app/.gitkeep
ca/intermediate/openssl.cnf
ca/intermediate/public/intermediate.cert.pem
ca/root/openssl.cnf
ca/root/public/ca.cert.pem
caderno/etapa-01.md
caderno/etapa-02.md
servidor/.gitkeep
```

---

## 7. Conclusão Técnica

A hipótese inicial foi integralmente confirmada:
1. **Conformidade com a Ficha 04 e RFC 5280:** Ambos os certificados utilizam exclusivamente **ECDSA P-256** (`prime256v1`) com assinatura `ecdsa-with-SHA256`, respeitando as validades decrescentes exigidas (**8 anos** para a CA Raiz: `08/12/2026` a `08/12/2034`; **4 anos** para a CA Intermediária: `08/12/2026` a `08/12/2030`).
2. **Restrições Criptográficas de Cadeia:** A CA Raiz possui `CA:TRUE` e uso crítico `Certificate Sign, CRL Sign` (`keyCertSign`, `cRLSign`). A CA Intermediária foi assinada com `copy_extensions = none` aplicando `CA:TRUE, pathlen:0` e `Certificate Sign, CRL Sign`, impedindo tecnicamente que emita novas sub-CAs e limitando o raio de impacto caso seja comprometida.
3. **Validação da Cadeia e Isolamento Offline:** `openssl verify` confirmou a confiança entre a Raiz e a Intermediária (`OK`, com `Authority Key Identifier` da Intermediária casando exatamente com o `Subject Key Identifier` da Raiz: `F6:05:96:...`). A chave privada da Raiz foi isolada fora do repositório e fora de `servidor/` (`../cartorio-norte-root-ca-offline/ca.key.pem`, permissões `700`/`400`), e a auditoria do Git comprovou zero chaves privadas ou senhas versionadas.
4. **Critério de Verificação da Etapa 2:** Atendido integralmente (`openssl x509 -text` exibe todas as extensões e `openssl verify` valida a intermediária), habilitando o avanço seguro para a **Etapa 3 (Certificados de Servidor e Cliente)**.




