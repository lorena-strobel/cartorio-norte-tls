# Caderno de Laboratório - Etapa 04: CRL (Lista de Certificados Revogados)

## 1. Identificação

- **Etapa:** 04 — CRL (Geração, Publicação HTTP, `CRL Distribution Points`, Teste de Revogação e Política de Atualização)
- **Data:** 08/12/2026
- **Horário:** 18:48
- **Autor:** Mateus de Souza Arruda (Pessoa A — Trilha A)
- **Disciplina:** Segurança de Sistemas de Computação (IFMT)
- **Professor:** Ruy de Oliveira
- **Ficha Designada:** **Ficha 04**

---

## 2. Hipótese (escrita antes da execução)

Ao configurar a CA Intermediária (`ca/intermediate/openssl.cnf`) com `crl_extensions = crl_ext` (`authorityKeyIdentifier = keyid:always`), `default_crl_days = 7` e `unique_subject = no`, gerar a CRL assinada em ECDSA P-256 (formatos PEM e DER), publicá-la via HTTP em `http://docs-int.cartorio-norte.lab:8080/intermediate.crl` e incluir essa URL na extensão `CRL Distribution Points` dos certificados folha:
1. A CRL inicial exibirá `No Revoked Certificates.`, `CRL Number: 1000` e `Next Update` em +7 dias, sendo baixável e verificável via HTTP sem depender de HTTPS.
2. Os certificados reemitidos do servidor (60 dias) e do cliente administrador (14 dias) conterão `X509v3 CRL Distribution Points` apontando para a URL HTTP definida.
3. Ao emitir um certificado descartável, `openssl verify -crl_check` o aceitará inicialmente (`OK`); após revogá-lo (`keyCompromise`) e regenerar a CRL, `openssl crl -text` (local e via HTTP) listará o serial revogado e `openssl verify -crl_check` passará a rejeitá-lo com `error 23 (certificate revoked)`, mantendo os certificados de servidor e administrador válidos (`OK`).

---

## 3. Item 1 — Geração da CRL Inicial pela CA Intermediária

### 3.1. Comandos Executados

```bash
git checkout -b etapa-04
echo 1000 > ca/intermediate/crlnumber
echo "unique_subject = no" > ca/intermediate/index.txt.attr

openssl ca -config ca/intermediate/openssl.cnf -gencrl \
  -out ca/intermediate/public/intermediate.crl.pem
openssl crl -in ca/intermediate/public/intermediate.crl.pem -outform DER \
  -out ca/intermediate/public/intermediate.crl
chmod 444 ca/intermediate/public/intermediate.crl.pem ca/intermediate/public/intermediate.crl

stat -c '%a %n' ca/intermediate/public/intermediate.crl.pem ca/intermediate/public/intermediate.crl
openssl crl -in ca/intermediate/public/intermediate.crl.pem -noout -text
openssl crl -in ca/intermediate/public/intermediate.crl.pem -noout -verify -CAfile ca/intermediate/public/intermediate.cert.pem
openssl crl -inform DER -in ca/intermediate/public/intermediate.crl -noout -verify -CAfile ca/intermediate/public/intermediate.cert.pem
```

### 3.2. Evidência

```text
444 ca/intermediate/public/intermediate.crl.pem
444 ca/intermediate/public/intermediate.crl
Certificate Revocation List (CRL):
        Version 2 (0x1)
        Signature Algorithm: ecdsa-with-SHA256
        Issuer: C=BR, ST=MT, O=Cartorio Norte, OU=PKI, CN=Cartorio Norte Intermediate CA
        Last Update: Dec  8 22:54:14 2026 GMT
        Next Update: Dec 15 22:54:14 2026 GMT
        CRL extensions:
            X509v3 Authority Key Identifier: 
                EB:BF:54:8E:ED:1E:27:BA:04:1F:DB:CB:EC:84:D0:2F:11:75:95:6A
            X509v3 CRL Number: 
                4096
No Revoked Certificates.
    Signature Algorithm: ecdsa-with-SHA256
    Signature Value:
        30:44:02:20:61:03:a9:ad:0b:73:30:d1:22:c1:de:d7:84:c4:
        9d:95:89:00:c7:c1:fc:10:11:c1:8d:43:34:d8:ba:38:9e:83:
        02:20:1b:3c:5b:b5:74:5d:c4:8c:b8:e8:8c:5c:86:0b:66:94:
        7a:f3:8d:b4:cc:28:21:65:5a:78:08:cf:c6:fb:95:15
verify OK
verify OK
```

