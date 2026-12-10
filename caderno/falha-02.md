# Caderno de Laboratório - Falha 02: Intermediária sem `pathLen` e `keyUsage`

## 1. Identificação

- **Falha:** 02 — Intermediária sem `pathLen` e `keyUsage`
- **Data:** 09/12/2026
- **Horário:** 21:51
- **Autor:** Mateus de Souza Arruda (Pessoa A — Trilha A)
- **Disciplina:** Segurança de Sistemas de Computação (IFMT)
- **Professor:** Ruy de Oliveira
- **Ficha Designada:** **Ficha 04** (`docs.cartorio-norte.lab`)
- **Base Estável de Origem:** `main` (`607c1e3`, pós `v1.0-parte1` e Falha 1)

---

## 2. Hipótese (escrita antes da execução)

Ao criar uma segunda CA Intermediária assinada pela nossa CA Raiz offline contendo apenas `basicConstraints = critical, CA:TRUE` — **omitindo deliberadamente `pathlen:0`** e **omitindo integralmente a extensão `keyUsage` (`keyCertSign`, `cRLSign`)** — e emitir por ela um certificado válido de servidor (`docs.cartorio-norte.lab`, 60 dias, SANs da Ficha 04) servido pelo Nginx:

1. **Risco estrutural da ausência de `pathlen:0`:** A intermediária deixa de estar restrita a assinar apenas certificados folha, podendo tecnicamente emitir sub-CAs arbitrárias em cascata (aumentando o raio de impacto caso seja comprometida).
2. **Divergência real entre clientes TLS (RFC 5280 §4.2.1.3 — ausência de `keyUsage`):**
   - Validadores permissivos que não ativam `X509_V_FLAG_X509_STRICT` por padrão (`openssl s_client` padrão, `curl` e `node` v24) deverão **aceitar** a cadeia (`Verify return code: 0 (ok)` / `HTTP 200 OK`) porque `CA:TRUE` está presente e `keyUsage` está ausente (não conflitante).
   - Validadores estritos RFC 5280 (`openssl s_client -x509_strict` e **`python3` 3.14**, que ativa `VERIFY_X509_STRICT` por padrão em `ssl.create_default_context()`) deverão **rejeitar** a cadeia apontando ausência de `keyUsage` na CA intermediária (`CA cert does not include key usage extension` / erro 24).
   - O **Firefox** (motor independente **NSS / `mozilla::pkix`**) será testado empiricamente para verificar se adota postura permissiva ou estrita frente a uma intermediária com `CA:TRUE` sem `keyUsage`.
3. **Correção e Reteste:** Ao remover a segunda intermediária, restaurar a cadeia oficial (emitida pela intermediária com `CA:TRUE, pathlen:0` e `keyUsage: Certificate Sign, CRL Sign`) e recriar o Nginx, **todos os 5 clientes** (inclusive `-x509_strict` e Python 3.14) deverão aceitar unanimemente a conexão.

---

## 3. Criação da 2ª Intermediária Sem `pathLen` e `keyUsage` + Emissão do Certificado do Servidor

### 3.1. Comandos Executados

```bash
# 1. Preparar 2ª intermediária isolada (ECDSA P-256) e gerar CSR
mkdir -p ca/intermediate-falha2/{private,public,csr,newcerts}
chmod 700 ca/intermediate-falha2/private
touch ca/intermediate-falha2/index.txt && echo 2000 > ca/intermediate-falha2/serial

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
  -out ca/intermediate-falha2/private/int2.key.pem
chmod 400 ca/intermediate-falha2/private/int2.key.pem

openssl req -config ca/intermediate-falha2/openssl.cnf -new -sha256 \
  -key ca/intermediate-falha2/private/int2.key.pem \
  -out ca/intermediate-falha2/csr/int2.csr.pem

# 2. Assinar 2ª intermediária com a CA Raiz offline SEM pathlen e SEM keyUsage
openssl ca -config ca/root/openssl.cnf \
  -keyfile ../cartorio-norte-root-ca-offline/ca.key.pem \
  -extensions v3_intermediate_ca_unrestricted \
  -days 1461 -notext -md sha256 \
  -in ca/intermediate-falha2/csr/int2.csr.pem \
  -out ca/intermediate-falha2/public/int2.cert.pem
chmod 444 ca/intermediate-falha2/public/int2.cert.pem

# 3. Emitir cert do servidor (60 dias, SANs da Ficha 04) pela 2ª intermediária e montar cadeia
openssl ca -config ca/intermediate-falha2/openssl.cnf \
  -extensions server_cert -days 60 -notext -md sha256 -batch \
  -in ca/server/csr/server.csr.pem \
  -out ca/intermediate-falha2/public/server-falha2.cert.pem

cat ca/intermediate-falha2/public/server-falha2.cert.pem ca/intermediate-falha2/public/int2.cert.pem \
  > ca/intermediate-falha2/public/server-falha2.chain.pem
chmod 444 ca/intermediate-falha2/public/server-falha2.cert.pem ca/intermediate-falha2/public/server-falha2.chain.pem

# 4. Inspeção de extensões da 2ª intermediária e comparação openssl verify (padrão vs. -x509_strict)
openssl x509 -noout -serial -subject -issuer -dates -ext basicConstraints,keyUsage -in ca/intermediate-falha2/public/int2.cert.pem
openssl verify -CAfile ca/root/public/ca.cert.pem -untrusted ca/intermediate-falha2/public/int2.cert.pem ca/intermediate-falha2/public/server-falha2.cert.pem
openssl verify -x509_strict -CAfile ca/root/public/ca.cert.pem -untrusted ca/intermediate-falha2/public/int2.cert.pem ca/intermediate-falha2/public/server-falha2.cert.pem
```

### 3.2. Evidência

```text
serial=1001
subject=C=BR, ST=MT, O=Cartorio Norte, OU=PKI, CN=Cartorio Norte Intermediate CA Sem Restricoes
issuer=C=BR, ST=MT, L=Cuiaba, O=Cartorio Norte, OU=PKI, CN=Cartorio Norte Root CA
notBefore=Dec 10 01:54:15 2026 GMT
notAfter=Dec 10 01:54:15 2030 GMT
X509v3 Basic Constraints: critical
    CA:TRUE
(Extensão X509v3 Key Usage ausente e pathlen ausente)

=== openssl verify (padrão vs. -x509_strict) ===
ca/intermediate-falha2/public/server-falha2.cert.pem: OK

C=BR, ST=MT, O=Cartorio Norte, OU=PKI, CN=Cartorio Norte Intermediate CA Sem Restricoes
error 92 at 1 depth lookup: CA cert does not include key usage extension
error ca/intermediate-falha2/public/server-falha2.cert.pem: verification failed
```

---

## 4. Injeção no Nginx e Comparação entre 5 Clientes TLS

### 4.1. Comandos Executados

```bash
# Injeção da cadeia defeituosa (volume em servidor/docker-compose.yml apontando para server-falha2.chain.pem:ro)
docker compose -f servidor/docker-compose.yml up -d --force-recreate nginx

# 1a. openssl s_client (padrão)
openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab -CAfile ca/root/public/ca.cert.pem -verify_hostname docs.cartorio-norte.lab </dev/null

# 1b. openssl s_client -x509_strict (RFC 5280 estrito)
openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab -CAfile ca/root/public/ca.cert.pem -verify_hostname docs.cartorio-norte.lab -x509_strict </dev/null

# 2. curl (libcurl / OpenSSL 3.5.5)
curl -sS -i --cacert ca/root/public/ca.cert.pem https://docs.cartorio-norte.lab/

# 3. Python 3.14 (ssl.create_default_context -> VERIFY_X509_STRICT ativo por padrão)
python3 -c "import ssl, urllib.request; ctx=ssl.create_default_context(cafile='ca/root/public/ca.cert.pem'); print(urllib.request.urlopen('https://docs.cartorio-norte.lab/', context=ctx).read().decode())"

# 4. Node.js v24 (https.get)
node -e "const https=require('https'), fs=require('fs'); https.get('https://docs.cartorio-norte.lab/', {ca: fs.readFileSync('ca/root/public/ca.cert.pem')}, r=>{let b=''; r.on('data',c=>b+=c); r.on('end',()=>console.log('HTTP', r.statusCode, b))}).on('error', e=>console.error(e.code, e.message))"
```

### 4.2. Evidências (Divergência Real entre Clientes)

```text
=== 1a. openssl s_client (padrão) -> ACEITOU ===
   i:C=BR, ST=MT, O=Cartorio Norte, OU=PKI, CN=Cartorio Norte Intermediate CA Sem Restricoes
   i:C=BR, ST=MT, L=Cuiaba, O=Cartorio Norte, OU=PKI, CN=Cartorio Norte Root CA
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Verify return code: 0 (ok)

=== 1b. openssl s_client (-x509_strict) -> REJEITOU ===
verify error:num=92:CA cert does not include key usage extension
Verify return code: 92 (CA cert does not include key usage extension)

=== 2. curl 8.18.0 (OpenSSL 3.5.5) -> ACEITOU ===
HTTP/1.1 200 OK
{"servico":"Cartório Norte — Portal de Documentos","dominio":"docs.cartorio-norte.lab","status":"operacional","docs":"/docs"}

=== 3. Python 3.14 (ssl VERIFY_X509_STRICT) -> REJEITOU ===
ssl.SSLCertVerificationError: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: CA cert does not include key usage extension (_ssl.c:1081)
urllib.error.URLError: <urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: CA cert does not include key usage extension (_ssl.c:1081)>

=== 4. Node.js v24 (https.get) -> ACEITOU ===
HTTP 200 {"servico":"Cartório Norte — Portal de Documentos","dominio":"docs.cartorio-norte.lab","status":"operacional","docs":"/docs"}
```

#### 5. Navegador (`Firefox` — motor `NSS / mozilla::pkix`) → **ACEITOU**

O Firefox aceitou a conexão (`HTTP 200`, cadeado válido sem alerta), exibindo no visualizador de certificados a cadeia emitida por `Cartorio Norte Intermediate CA Sem Restricoes`:

![Firefox aceitando 200 OK com a intermediária sem restrições](img/falha-02-intermediaria-sem-pathlen-e-keyusage-1.png)

![Cadeia exibida no Firefox com Cartorio Norte Intermediate CA Sem Restricoes](img/falha-02-intermediaria-sem-pathlen-e-keyusage-2.png)

### 4.3. Quadro Comparativo de Validação entre Clientes

| Cliente / Motor TLS | Resultado com Intermediária sem `pathLen` e `keyUsage` | Motivo Técnico |
| :--- | :---: | :--- |
| **`openssl s_client` (padrão)** | **Aceitou** (`Verify return code: 0`) | OpenSSL sem `X509_V_FLAG_X509_STRICT` permite CA com `CA:TRUE` sem extensão `keyUsage`. |
| **`curl` 8.18.0** | **Aceitou** (`HTTP 200 OK`) | Usa `libcurl` + OpenSSL sem flag estrita de `keyUsage` em CA. |
| **`Node.js` v24 (`https.get`)** | **Aceitou** (`HTTP 200`) | Usa OpenSSL em modo padrão (permissivo quando `keyUsage` está ausente). |
| **`Firefox` (`NSS / mozilla::pkix`)** | **Aceitou** (`HTTP 200`, cadeado válido) | `mozilla::pkix` exige `CA:TRUE`, mas trata a ausência total de `keyUsage` em CA como ausência de restrição explícita (RFC 5280 legado). |
| **`openssl s_client -x509_strict`** | **Rejeitou** (`error 92`) | Modo estrito RFC 5280 exige `keyUsage` com `keyCertSign` em toda CA (`CA cert does not include key usage extension`). |
| **`Python 3.14` (`ssl` padrão)** | **Rejeitou** (`SSLCertVerificationError`) | Desde o Python 3.13+, `ssl.create_default_context()` ativa `VERIFY_X509_STRICT` por padrão, rejeitando CAs sem `keyUsage` (`error 92`). |

---

## 5. Correção e Reteste

### 5.1. Comandos de Correção e Reteste

```bash
# 1. Restaurar configuração oficial, remover completamente a 2ª intermediária e recriar Nginx
git checkout main -- servidor/docker-compose.yml ca/root/openssl.cnf
rm -rf ca/intermediate-falha2
docker compose -f servidor/docker-compose.yml up -d --force-recreate nginx

# 2. Reteste em todos os clientes (inclusive os validadores estritos que haviam falhado)
openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab -CAfile ca/root/public/ca.cert.pem -verify_hostname docs.cartorio-norte.lab -x509_strict -tls1_3 -groups X25519 </dev/null
curl -sS -o /dev/null -w "CURL HTTP: %{http_code}\n" --cacert ca/root/public/ca.cert.pem https://docs.cartorio-norte.lab/
python3 -c "import ssl, urllib.request; ctx=ssl.create_default_context(cafile='ca/root/public/ca.cert.pem'); r=urllib.request.urlopen('https://docs.cartorio-norte.lab/', context=ctx); print('PYTHON HTTP:', r.status, r.read().decode())"
node -e "const https=require('https'), fs=require('fs'); https.get('https://docs.cartorio-norte.lab/', {ca: fs.readFileSync('ca/root/public/ca.cert.pem')}, r=>{console.log('NODE HTTP:', r.statusCode); r.resume()})"
```

### 5.2. Evidência do Reteste (Aceitação Unânime)

```text
=== openssl s_client -x509_strict ===
   i:C=BR, ST=MT, O=Cartorio Norte, OU=PKI, CN=Cartorio Norte Intermediate CA
   i:C=BR, ST=MT, L=Cuiaba, O=Cartorio Norte, OU=PKI, CN=Cartorio Norte Root CA
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Verify return code: 0 (ok)

=== curl ===
CURL HTTP: 200

=== Python 3.14 (VERIFY_X509_STRICT) ===
PYTHON HTTP: 200 {"servico":"Cartório Norte — Portal de Documentos","dominio":"docs.cartorio-norte.lab","status":"operacional","docs":"/docs"}

=== Node.js v24 ===
NODE HTTP: 200
```

- **Firefox (`https://docs.cartorio-norte.lab/`):** recarregado com cadeado válido e visualizador de certificados confirmando o retorno do emissor oficial **`Cartorio Norte Intermediate CA`** (`CA:TRUE, pathlen:0` e `Key Usage: Certificate Sign, CRL Sign`).

---

## 6. Conclusão Técnica

A hipótese inicial foi integralmente confirmada:
1. **Divergência real entre implementações TLS:** A mesma cadeia assinada pela intermediária sem `pathLen` e sem `keyUsage` (`CN=Cartorio Norte Intermediate CA Sem Restricoes`) foi **aceita** por `openssl s_client` padrão, `curl 8.18.0`, `Node.js v24` e `Firefox` (NSS/`mozilla::pkix`), mas **rejeitada** pelos validadores estritos RFC 5280 (`openssl s_client -x509_strict` e `Python 3.14` com `VERIFY_X509_STRICT`, retornando `error 92: CA cert does not include key usage extension`).
2. **Por que `pathlen:0` e `keyUsage` são críticos na PKI (RFC 5280):** Testar um servidor apenas em `curl` ou no navegador pode mascarar uma CA mal configurada que quebra integrações estritas (como clientes Python 3.13+/3.14, Go ou OpenSSL estrito). Além disso, a ausência de `pathlen:0` permite que uma intermediária comprometida emita novas sub-CAs ilimitadamente, rompendo o modelo de contenção de danos da hierarquia em dois níveis.
3. **Retorno ao estado seguro:** Após remover `ca/intermediate-falha2/` e restaurar a cadeia oficial de `main`, todos os 5 clientes — inclusive `openssl -x509_strict` e `Python 3.14` — passaram a validar com `0 (ok)` / `HTTP 200`, preservando `servidor/` e `ca/` idênticos a `v1.0-parte1`.



