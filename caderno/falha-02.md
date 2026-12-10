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

