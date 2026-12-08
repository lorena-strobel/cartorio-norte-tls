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

