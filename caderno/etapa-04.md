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

---

## 4. Item 2 — Publicação HTTP da CRL e `CRL Distribution Points` nos Certificados

### 4.1. Comandos Executados

```bash
chmod 644 ca/intermediate/public/server.cert.pem ca/intermediate/public/admin.cert.pem ca/intermediate/public/server.chain.pem
chmod 600 ca/client/private/admin.p12

openssl ca -config ca/intermediate/openssl.cnf \
  -extensions server_cert -days 60 -notext -md sha256 \
  -in ca/server/csr/server.csr.pem \
  -out ca/intermediate/public/server.cert.pem

openssl ca -config ca/intermediate/openssl.cnf \
  -extensions client_cert -days 14 -notext -md sha256 \
  -in ca/client/csr/admin.csr.pem \
  -out ca/intermediate/public/admin.cert.pem

cat ca/intermediate/public/server.cert.pem ca/intermediate/public/intermediate.cert.pem \
  > ca/intermediate/public/server.chain.pem
chmod 444 ca/intermediate/public/server.cert.pem ca/intermediate/public/admin.cert.pem ca/intermediate/public/server.chain.pem

openssl pkcs12 -export \
  -inkey ca/client/private/admin.key.pem \
  -in ca/intermediate/public/admin.cert.pem \
  -certfile ca/intermediate/public/intermediate.cert.pem \
  -name "Admin Cartorio Norte (mTLS)" \
  -out ca/client/private/admin.p12
chmod 400 ca/client/private/admin.p12

openssl x509 -noout -serial -subject -dates -ext crlDistributionPoints,subjectAltName -in ca/intermediate/public/server.cert.pem
openssl x509 -noout -serial -subject -dates -ext crlDistributionPoints -in ca/intermediate/public/admin.cert.pem
openssl verify -crl_check -CAfile ca/root/public/ca.cert.pem -untrusted ca/intermediate/public/intermediate.cert.pem -CRLfile ca/intermediate/public/intermediate.crl.pem ca/intermediate/public/server.cert.pem ca/intermediate/public/admin.cert.pem
openssl verify -CAfile ca/root/public/ca.cert.pem -untrusted ca/intermediate/public/server.chain.pem ca/intermediate/public/server.chain.pem

python3 -m http.server 8080 --bind 127.0.0.1 --directory ca/intermediate/public &
curl -sSfI --resolve docs-int.cartorio-norte.lab:8080:127.0.0.1 http://docs-int.cartorio-norte.lab:8080/intermediate.crl
curl -sSf --resolve docs-int.cartorio-norte.lab:8080:127.0.0.1 http://docs-int.cartorio-norte.lab:8080/intermediate.crl | openssl crl -inform DER -noout -issuer -lastupdate -nextupdate -crlnumber
```

### 4.2. Evidência

#### Certificados Reemitidos com `CRL Distribution Points` e Validação `-crl_check`

```text
serial=1002
subject=C=BR, ST=MT, L=Cuiaba, O=Cartorio Norte, OU=Servidor Web, CN=docs.cartorio-norte.lab
notBefore=Dec  8 23:01:33 2026 GMT
notAfter=Feb  6 23:01:33 2027 GMT
X509v3 Subject Alternative Name: 
    DNS:docs.cartorio-norte.lab, DNS:docs-int.cartorio-norte.lab, IP Address:FD00:0:0:0:0:0:0:20
X509v3 CRL Distribution Points: 
    Full Name:
      URI:http://docs-int.cartorio-norte.lab:8080/intermediate.crl

---
serial=1003
subject=C=BR, ST=MT, L=Cuiaba, O=Cartorio Norte, OU=Administracao, CN=admin.docs.cartorio-norte.lab
notBefore=Dec  8 23:03:27 2026 GMT
notAfter=Dec 22 23:03:27 2026 GMT
X509v3 CRL Distribution Points: 
    Full Name:
      URI:http://docs-int.cartorio-norte.lab:8080/intermediate.crl

---
ca/intermediate/public/server.cert.pem: OK
ca/intermediate/public/admin.cert.pem: OK
ca/intermediate/public/server.chain.pem: OK
```

#### Publicação HTTP da CRL (`Content-type: application/pkix-crl`)

```text
HTTP/1.0 200 OK
Server: SimpleHTTP/0.6 Python/3.14.4
Date: Tue, 08 Dec 2026 23:06:51 GMT
Content-type: application/pkix-crl
Content-Length: 295
Last-Modified: Tue, 08 Dec 2026 22:56:10 GMT

issuer=C=BR, ST=MT, O=Cartorio Norte, OU=PKI, CN=Cartorio Norte Intermediate CA
lastUpdate=Dec  8 22:54:14 2026 GMT
nextUpdate=Dec 15 22:54:14 2026 GMT
crlNumber=0x1000
```

---

## 5. Item 3 — Teste de Revogação com Certificado Descartável

### 5.1. Comandos Executados

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
  -out ca/client/private/descartavel.key.pem
chmod 400 ca/client/private/descartavel.key.pem

openssl req -new -sha256 \
  -key ca/client/private/descartavel.key.pem \
  -subj "/C=BR/ST=MT/L=Cuiaba/O=Cartorio Norte/OU=Teste Revogacao/CN=descartavel.docs.cartorio-norte.lab" \
  -out ca/client/csr/descartavel.csr.pem

openssl ca -config ca/intermediate/openssl.cnf \
  -extensions client_cert -days 14 -notext -md sha256 \
  -in ca/client/csr/descartavel.csr.pem \
  -out ca/client/csr/descartavel.cert.pem

# Validação ANTES da revogação
openssl verify -crl_check \
  -CAfile ca/root/public/ca.cert.pem \
  -untrusted ca/intermediate/public/intermediate.cert.pem \
  -CRLfile ca/intermediate/public/intermediate.crl.pem \
  ca/client/csr/descartavel.cert.pem

# Revogação e regeneração da CRL (PEM e DER)
openssl ca -config ca/intermediate/openssl.cnf \
  -revoke ca/client/csr/descartavel.cert.pem -crl_reason keyCompromise

chmod 644 ca/intermediate/public/intermediate.crl.pem ca/intermediate/public/intermediate.crl
openssl ca -config ca/intermediate/openssl.cnf -gencrl \
  -out ca/intermediate/public/intermediate.crl.pem
openssl crl -in ca/intermediate/public/intermediate.crl.pem -outform DER \
  -out ca/intermediate/public/intermediate.crl
chmod 444 ca/intermediate/public/intermediate.crl.pem ca/intermediate/public/intermediate.crl

# Validação APÓS revogação (local e via HTTP) e limpeza da chave descartável
openssl crl -in ca/intermediate/public/intermediate.crl.pem -noout -text
openssl verify -crl_check -CAfile ca/root/public/ca.cert.pem -untrusted ca/intermediate/public/intermediate.cert.pem -CRLfile ca/intermediate/public/intermediate.crl.pem ca/client/csr/descartavel.cert.pem
openssl verify -crl_check -CAfile ca/root/public/ca.cert.pem -untrusted ca/intermediate/public/intermediate.cert.pem -CRLfile ca/intermediate/public/intermediate.crl.pem ca/intermediate/public/server.cert.pem ca/intermediate/public/admin.cert.pem
curl -sSf --resolve docs-int.cartorio-norte.lab:8080:127.0.0.1 http://docs-int.cartorio-norte.lab:8080/intermediate.crl | openssl crl -inform DER -noout -crlnumber -text | grep -A 5 -E "CRL Number|Revoked Certificates"
rm -f ca/client/private/descartavel.key.pem
```

### 5.2. Evidência

#### Validação Antes da Revogação

```text
ca/client/csr/descartavel.cert.pem: OK
```

#### CRL Atualizada (`openssl crl -text`) Listando o Certificado Descartável Revogado

```text
Certificate Revocation List (CRL):
        Version 2 (0x1)
        Signature Algorithm: ecdsa-with-SHA256
        Issuer: C=BR, ST=MT, O=Cartorio Norte, OU=PKI, CN=Cartorio Norte Intermediate CA
        Last Update: Dec  8 23:15:53 2026 GMT
        Next Update: Dec 15 23:15:53 2026 GMT
        CRL extensions:
            X509v3 Authority Key Identifier: 
                EB:BF:54:8E:ED:1E:27:BA:04:1F:DB:CB:EC:84:D0:2F:11:75:95:6A
            X509v3 CRL Number: 
                4097
Revoked Certificates:
    Serial Number: 1004
        Revocation Date: Dec  8 23:14:15 2026 GMT
        CRL entry extensions:
            X509v3 CRL Reason Code: 
                Key Compromise
    Signature Algorithm: ecdsa-with-SHA256
    Signature Value:
        30:46:02:21:00:81:27:7b:54:eb:ea:52:3a:53:72:cb:ec:43:
        70:1f:7d:44:93:02:7d:79:29:ac:d5:68:79:86:cd:81:ac:e9:
        d5:02:21:00:dc:48:1f:00:bd:b6:f5:bb:d4:aa:89:48:4b:35:
        77:83:52:51:2c:15:8e:71:f5:5b:ac:9a:bf:97:84:26:3f:6e
```

#### Validação Após a Revogação (Rejeição do Descartável, Aceitação de Servidor/Admin e Confirmação HTTP)

```text
C=BR, ST=MT, L=Cuiaba, O=Cartorio Norte, OU=Teste Revogacao, CN=descartavel.docs.cartorio-norte.lab
error 23 at 0 depth lookup: certificate revoked
error ca/client/csr/descartavel.cert.pem: verification failed

ca/intermediate/public/server.cert.pem: OK
ca/intermediate/public/admin.cert.pem: OK

# Confirmação via HTTP (DER):
            X509v3 CRL Number: 
                4097
Revoked Certificates:
    Serial Number: 1004
        Revocation Date: Dec  8 23:14:15 2026 GMT
        CRL entry extensions:
            X509v3 CRL Reason Code: 
                Key Compromise
```

---

## 6. Item 4 — Justificativa Técnica do Intervalo de Atualização da CRL (para o Relatório)

### 6.1. Política Adotada

- **Intervalo regular (`thisUpdate` → `nextUpdate`):** **7 dias** (`default_crl_days = 7` em `ca/intermediate/openssl.cnf`), com reemissão preventiva antes do vencimento de `nextUpdate`.
- **Reemissão emergencial sob demanda:** sempre que ocorrer revogação por incidente (`keyCompromise`, perda de dispositivo ou desligamento de administrador), a CRL é regenerada imediatamente (incrementando `CRL Number`) e o servidor web (Nginx) é recarregado (`nginx -s reload`), reduzindo a janela efetiva de revogação no endpoint `/admin` de dias para segundos.

### 6.2. Fundamentação Técnica (RFC 5280, NIST SP 800-52 Rev. 2, Ristić e Ficha 04)

1. **Coerência com as validades curtas da Ficha 04:** Na Ficha 04, o certificado mais curto é o de cliente mTLS (**14 dias**) e o do servidor é de **60 dias**. A validade curta já reduz estruturalmente a superfície de exposição; fixar `nextUpdate` em **7 dias** (metade da vida do certificado de cliente) acompanha a cadência curta da ficha sem exigir rotação manual diária que causaria falhas operacionais (`CRL has expired`) em laboratório.
2. **Trade-off entre janela de exposição e disponibilidade (*fail-closed*):** Em verificações rigorosas de CRL (como `ssl_crl` no Nginx e `openssl verify -crl_check`), uma CRL vencida faz o validador rejeitar **todos** os certificados emitidos pela CA até que uma nova CRL seja publicada. Intervalos excessivamente curtos (ex.: 1–6 horas) aumentam o risco de indisponibilidade caso a CA Intermediária esteja temporariamente offline; intervalos muito longos (ex.: 30–90 dias) ampliam demais a janela em que um cliente com CRL em cache continua confiando em um certificado comprometido. O ciclo de **7 dias + reemissão emergencial sob demanda** equilibra ambos os riscos.
3. **Por que publicação via HTTP puro (`http://docs-int.cartorio-norte.lab:8080/intermediate.crl`):** Conforme a RFC 5280 e Ristić (*Bulletproof TLS and PKI*), a distribuição da CRL usa HTTP sem TLS para evitar dependência circular durante o handshake e conflito com HSTS do domínio principal (`docs.cartorio-norte.lab`). A autenticidade e integridade da lista são asseguradas criptograficamente pela assinatura `ecdsa-with-SHA256` da CA Intermediária e pelo `CRL Number` monotônico (que protege contra replay de CRLs antigas).
4. **Limitações conhecidas da CRL:** Clientes externos podem manter a CRL em cache até `nextUpdate`, e o tamanho da lista cresce linearmente com o número de revogações. No escopo deste projeto (PKI privada de pequeno porte com mTLS verificado no servidor), o Nginx lê a CRL diretamente em disco com recarga instantânea — cenário cuja latência real será medida empiricamente na **Falha 3**.

---

## 7. Conclusão Técnica

A hipótese inicial foi integralmente confirmada:
1. **CRL assinada pela Intermediária:** Emitida nos formatos PEM (`intermediate.crl.pem`) e DER (`intermediate.crl`, MIME `application/pkix-crl`), com assinatura `ecdsa-with-SHA256`, `Authority Key Identifier` correspondente à CA Intermediária, `CRL Number` monotônico (`4096` → `4097`) e janela `nextUpdate` de 7 dias.
2. **Publicação HTTP e `CRL Distribution Points`:** Ambos os certificados folha reemitidos (`server.cert.pem` serial `1002` e `admin.cert.pem` serial `1003`, além de `server.chain.pem` e `admin.p12`) carregam `URI:http://docs-int.cartorio-norte.lab:8080/intermediate.crl`, validada via `curl` + `openssl crl -inform DER`.
3. **Revogação comprovada com certificado descartável:** O certificado descartável (`serial=1004`) foi aceito antes da revogação (`OK`), revogado com motivo `Key Compromise`, listado em `openssl crl -text` (local e HTTP) e imediatamente rejeitado por `openssl verify -crl_check` com `error 23 at 0 depth lookup: certificate revoked`, sem impactar os certificados válidos de servidor e administrador (`OK`).
4. **Critério de Verificação da Etapa 4:** Atendido integralmente (*"openssl crl -text lista o certificado revogado"*), com justificativa formal do intervalo de atualização e zero segredos no Git, habilitando o avanço para a **Etapa 5 (Servidor Web Nginx em Docker com TLS 1.3, `X25519`, HSTS e mTLS + CRL em `/admin`)**.




