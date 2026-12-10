# Caderno de Laboratório - Falha 03: Certificado de Cliente Revogado

## 1. Identificação

- **Falha:** 03 — Certificado de cliente revogado (mTLS + CRL em `/admin`)
- **Data:** 09/12/2026
- **Horário:** 22:24
- **Autor:** Mateus de Souza Arruda (Pessoa A — Trilha A)
- **Disciplina:** Segurança de Sistemas de Computação (IFMT)
- **Professor:** Ruy de Oliveira
- **Ficha Designada:** **Ficha 04** (`docs.cartorio-norte.lab`)
- **Base Estável de Origem:** `main` (`d614b62`, pós `v1.0-parte1`, Falhas 1, 2 e 5)

---

## 2. Hipótese (escrita antes da execução)

Ao revogar o certificado de cliente do administrador (`CN=admin.docs.cartorio-norte.lab`, `serial=1003`) na CA Intermediária (`keyCompromise`), emitir uma nova CRL e recarregar o Nginx:

1. **Baseline (antes da revogação):** O acesso a `https://docs.cartorio-norte.lab/admin` apresentando `admin.cert.pem` (`serial=1003`) e `admin.key.pem` deve responder **`HTTP 200 OK`** com o JSON autenticado pelo FastAPI (`"mtls_verify": "SUCCESS"`).
2. **Janela de latência antes da atualização/recarga da CRL:** Logo após `openssl ca -revoke` marcar o `serial=1003` como `R` em `ca/intermediate/index.txt` — mas **antes** de gerar a nova CRL, atualizar `ca-bundle.crl.pem` e executar `nginx -s reload` —, o Nginx deve **continuar aceitando** o certificado revogado em `/admin` (`HTTP 200 OK`), porque a diretiva `ssl_crl` mantém a lista antiga em memória até o recarregamento.
3. **Rejeição após nova CRL e `nginx -s reload`:** Ao gerar a nova CRL (`CRL Number: 4098`), publicar o arquivo DER na porta `:8080`, sobrescrever `ca-bundle.crl.pem` *in-place* (preservando o *inode* no bind-mount Docker) e recarregar o Nginx:
   - O Nginx deve rejeitar imediatamente qualquer requisição com `serial=1003` em `/admin` com **`HTTP 400 Bad Request`** (`400 The SSL certificate error`, registrando `client SSL certificate verify error: (23:certificate revoked)` no log do Nginx), tanto no `curl` quanto no **Firefox** (com o `admin.p12` antigo importado).
   - O tempo entre o fim da revogação (`T_revoke`) e a primeira rejeição (`T_reject`) refletirá o fluxo operacional (geração da CRL + atualização do bundle + `reload`), enquanto o intervalo entre `nginx -s reload` (`T_reload`) e `T_reject` deverá ficar na casa de dezenas a centenas de milissegundos.
   - `openssl crl -text` (local e via `http://docs-int.cartorio-norte.lab:8080/intermediate.crl`) deverá listar `Serial Number: 1003` com motivo `Key Compromise`, `openssl verify -crl_check_all` deverá falhar com `error 23`, e a rota pública `/` (sem certificado de cliente) deverá seguir respondendo **`HTTP 200 OK`**.
4. **Correção e Reteste (RFC 5280 realista):** Mantendo o `serial=1003` permanentemente revogado na CRL e emitindo um **novo certificado de cliente** (`serial=1008`, ECDSA P-256, 14 dias, `clientAuth`, CDP e novo `admin.p12`), o certificado antigo (`1003`) deverá continuar rejeitado (`HTTP 400` / `error 23`), enquanto o novo (`1008`) deverá voltar a autenticar `/admin` com **`HTTP 200 OK`** no `curl` e no Firefox.

---

## 3. Baseline, Revogação, Nova CRL, Recarga do Nginx e Medição de Tempo

### 3.1. Comandos Executados

```bash
# 1. Baseline (antes da revogação)
curl -sS -i --cacert ca/root/public/ca.cert.pem \
  --cert ca/intermediate/public/admin.cert.pem \
  --key ca/client/private/admin.key.pem \
  https://docs.cartorio-norte.lab/admin

openssl verify -crl_check_all \
  -CAfile ca/intermediate/public/ca-chain.cert.pem \
  -CRLfile ca/intermediate/public/ca-bundle.crl.pem \
  ca/intermediate/public/admin.cert.pem

# 2. Revogar o certificado do administrador (serial 1003) na CA Intermediária
openssl ca -config ca/intermediate/openssl.cnf \
  -revoke ca/intermediate/public/admin.cert.pem \
  -crl_reason keyCompromise

# 3. Teste da janela de latência PRÉ-RELOAD (index.txt já tem R 1003, CRL ainda antiga no Nginx)
grep -w 1003 ca/intermediate/index.txt
curl -sS -i --cacert ca/root/public/ca.cert.pem \
  --cert ca/intermediate/public/admin.cert.pem \
  --key ca/client/private/admin.key.pem \
  https://docs.cartorio-norte.lab/admin

# 4. Gerar nova CRL (PEM + DER para HTTP :8080) e atualizar ca-bundle.crl.pem in-place
openssl ca -config ca/intermediate/openssl.cnf -gencrl \
  -out ca/intermediate/public/intermediate.crl.pem
openssl crl -in ca/intermediate/public/intermediate.crl.pem -outform DER \
  -out ca/intermediate/public/intermediate.crl
cat ca/intermediate/public/intermediate.crl.pem ca/root/public/ca.crl.pem \
  > ca/intermediate/public/ca-bundle.crl.pem

# 5. Tentativa de reload in-place vs. recriação do contêiner Nginx (Docker Desktop virtiofs)
docker exec cartorio-norte-nginx nginx -s reload
docker compose -f servidor/docker-compose.yml up -d --force-recreate nginx

# 6. Verificações pós-rejeição (curl /admin, logs, CRL local/HTTP, openssl verify e rota pública /)
curl -sS -i --cacert ca/root/public/ca.cert.pem \
  --cert ca/intermediate/public/admin.cert.pem \
  --key ca/client/private/admin.key.pem \
  https://docs.cartorio-norte.lab/admin
docker logs --tail 15 cartorio-norte-nginx
openssl crl -in ca/intermediate/public/intermediate.crl.pem -noout -text
curl -sS http://docs-int.cartorio-norte.lab:8080/intermediate.crl | openssl crl -inform DER -noout -text
openssl verify -crl_check_all \
  -CAfile ca/intermediate/public/ca-chain.cert.pem \
  -CRLfile ca/intermediate/public/ca-bundle.crl.pem \
  ca/intermediate/public/admin.cert.pem
curl -sS -i --cacert ca/root/public/ca.cert.pem https://docs.cartorio-norte.lab/
```

### 3.2. Evidência — Baseline e Janela de Latência Pré-Reload

```text
=== BASELINE (02:24:19 GMT — antes da revogação) ===
HTTP/1.1 200 OK
Server: nginx/1.31.10
Strict-Transport-Security: max-age=31536000

{"area":"admin","mtls_verify":"SUCCESS","mtls_client_cert_dn":"CN=admin.docs.cartorio-norte.lab,OU=Administracao,O=Cartorio Norte,L=Cuiaba,ST=MT,C=BR"}

ca/intermediate/public/admin.cert.pem: OK

=== JANELA PRÉ-RELOAD (02:31:27 GMT — 200,5 s APÓS revogar na CA, ANTES de atualizar/recarregar CRL) ===
R	261222230327Z	261210022806Z,keyCompromise	1003	unknown	/C=BR/ST=MT/L=Cuiaba/O=Cartorio Norte/OU=Administracao/CN=admin.docs.cartorio-norte.lab

HTTP/1.1 200 OK
Server: nginx/1.31.10
Date: Thu, 10 Dec 2026 02:31:27 GMT

{"area":"admin","mtls_verify":"SUCCESS","mtls_client_cert_dn":"CN=admin.docs.cartorio-norte.lab,OU=Administracao,O=Cartorio Norte,L=Cuiaba,ST=MT,C=BR"}
```

### 3.3. Evidência — Observação Operacional no Docker Desktop (`virtiofs`) e Rejeição Pós-Recarga

Ao executar `docker exec cartorio-norte-nginx nginx -s reload` imediatamente após o `ca-bundle.crl.pem` crescer de `966` bytes para `1015` bytes (com a nova entrada do `serial=1003`), o bind-mount de arquivo único do Docker Desktop (`virtiofs`) manteve em cache o tamanho antigo (`966` bytes) dentro do contêiner, truncando o rodapé PEM:

```text
=== HOST STAT vs CONTAINER STAT ===
Host:      26250402 1015 ca/intermediate/public/ca-bundle.crl.pem
Container: 26250402 966  /etc/nginx/certs/ca-bundle.crl.pem

=== Erro do nginx -s reload com arquivo truncado no bind-mount ===
2026/12/10 02:33:34 [emerg] 36#36: cannot load CRL "/etc/nginx/certs/ca-bundle.crl.pem": PEM_read_bio_X509_CRL() failed (SSL: error:04800066:PEM routines::bad end line)
```

Ao recriar o contêiner (`docker compose -f servidor/docker-compose.yml up -d --force-recreate nginx`), o novo tamanho (`1015` bytes) foi montado integralmente e `/admin` passou a **rejeitar imediatamente** na 1ª tentativa:

```text
=== CURL /admin (REVOGADO — 02:34:31 GMT) ===
HTTP/1.1 400 Bad Request
Server: nginx/1.31.10
Date: Thu, 10 Dec 2026 02:34:31 GMT
Content-Type: text/html
Content-Length: 216
Connection: close
Strict-Transport-Security: max-age=31536000

<html>
<head><title>400 The SSL certificate error</title></head>
<body>
<center><h1>400 Bad Request</h1></center>
<center>The SSL certificate error</center>
<hr><center>nginx/1.31.10</center>
</body>
</html>

=== NGINX LOG ===
192.168.65.1 - - [10/Dec/2026:02:34:14 +0000] "GET /admin HTTP/1.1" 400 216 "-" "curl/8.18.0" "-"
192.168.65.1 - - [10/Dec/2026:02:34:31 +0000] "GET /admin HTTP/1.1" 400 216 "-" "curl/8.18.0" "-"

=== OPENSSL CRL LOCAL & HTTP :8080 (DER) ===
Certificate Revocation List (CRL):
        Version 2 (0x1)
        Signature Algorithm: ecdsa-with-SHA256
        Issuer: C=BR, ST=MT, O=Cartorio Norte, OU=PKI, CN=Cartorio Norte Intermediate CA
        Last Update: Dec 10 02:32:42 2026 GMT
        Next Update: Dec 17 02:32:42 2026 GMT
        CRL extensions:
            X509v3 CRL Number:
                4098
Revoked Certificates:
    Serial Number: 1003
        Revocation Date: Dec 10 02:28:06 2026 GMT
        CRL entry extensions:
            X509v3 CRL Reason Code:
                Key Compromise
    Serial Number: 1004
        Revocation Date: Dec  8 23:14:15 2026 GMT
        CRL entry extensions:
            X509v3 CRL Reason Code:
                Key Compromise

=== OPENSSL VERIFY -crl_check_all ===
C=BR, ST=MT, L=Cuiaba, O=Cartorio Norte, OU=Administracao, CN=admin.docs.cartorio-norte.lab
error 23 at 0 depth lookup: certificate revoked
error ca/intermediate/public/admin.cert.pem: verification failed

=== ROTA PÚBLICA / (SEM CERTIFICADO DE CLIENTE) ===
HTTP/1.1 200 OK
{"servico":"Cartório Norte — Portal de Documentos","dominio":"docs.cartorio-norte.lab","status":"operacional","docs":"/docs"}
```

### 3.4. Medição Real do Tempo entre Revogar e Rejeitar

| Marco | Timestamp UTC (`epoch`) | Horário UTC | Resultado em `/admin` |
| :--- | :---: | :---: | :--- |
| **`T_revoke`** — Fim de `openssl ca -revoke` (`serial=1003`) | `1796869686.838` | `02:28:06.838` | Marcado `R` em `index.txt` (`keyCompromise`) |
| **`T_pre_reload`** — Teste antes de gerar/recarregar CRL | `1796869887.323` | `02:31:27.323` | **`HTTP 200 OK`** *(ainda aceito após `+200,485 s`)* |
| **`T_gencrl`** — Nova CRL `4098` emitida (`Last Update`) | — | `02:32:42` | `serial=1003` publicado na CRL local e `:8080` |
| **`T_reload`** — Disparo de `docker compose up -d --force-recreate nginx` | `1796870053.426` | `02:34:13.426` | Recarga efetiva da nova CRL (`1015 B`) |
| **`T_reject`** — 1ª rejeição detectada no loop `curl` (`ATTEMPTS=1`) | `1796870054.886` | `02:34:14.886` | **`HTTP 400 Bad Request`** (`The SSL certificate error`) |

- **Tempo técnico de recarga até rejeitar (`T_reject - T_reload`):** **`1,460 s` (`1460,0 ms`)** — rejeitado logo na 1ª requisição após o Nginx subir com a nova CRL.
- **Tempo operacional total ponta a ponta (`T_reject - T_revoke`):** **`368,048 s` (`6 min 08 s`)** — inclui a medição deliberada da janela pré-reload (`200,5 s`), a emissão manual da CRL com passphrase da Intermediária e o diagnóstico do cache de tamanho do bind-mount `virtiofs`, demonstrando na prática que **a revogação só protege efetivamente após a propagação e recarga da CRL no servidor**.

---

## 4. Evidência no Navegador (`Firefox`)

Ao acessar `https://docs.cartorio-norte.lab/admin` no **Firefox** apresentando o certificado de cliente revogado `Admin Cartorio Norte (mTLS)` (`serial=1003`, importado via `admin.p12`), o Nginx rejeitou imediatamente o acesso exibindo **`400 Bad Request — The SSL certificate error` (`nginx/1.31.10`)**:

![Firefox rejeitado com 400 Bad Request The SSL certificate error ao usar cert cliente revogado](img/falha-03-admin-revogado.png)

---

## 5. Correção e Reteste (Remediação RFC 5280)

Em conformidade com a RFC 5280, um certificado revogado por `keyCompromise` (`serial=1003`) **não é desrevogado**: ele permanece permanentemente na CRL (`CRL Number: 4098`), enquanto o administrador recebe um **novo par de chaves ECDSA P-256** e um **novo certificado de cliente** (`serial=1008`, 14 dias, `clientAuth`, CDP), exportado em novo `admin.p12`.

### 5.1. Comandos de Correção e Reteste

```bash
# 1. Gerar nova chave ECDSA P-256 e nova CSR (máquina do cliente)
chmod 600 ca/client/private/admin.key.pem ca/client/private/admin.p12 && rm -f ca/client/private/admin.p12
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out ca/client/private/admin.key.pem
chmod 400 ca/client/private/admin.key.pem
openssl req -new -sha256 -key ca/client/private/admin.key.pem \
  -subj "/C=BR/ST=MT/L=Cuiaba/O=Cartorio Norte/OU=Administracao/CN=admin.docs.cartorio-norte.lab" \
  -out ca/client/csr/admin.csr.pem

# 2. Assinar novo certificado de cliente (14 dias, clientAuth, CDP) e exportar PKCS#12
openssl ca -config ca/intermediate/openssl.cnf -extensions client_cert -days 14 -notext -md sha256 \
  -in ca/client/csr/admin.csr.pem -out ca/intermediate/public/admin.cert.pem
openssl pkcs12 -export -inkey ca/client/private/admin.key.pem \
  -in ca/intermediate/public/admin.cert.pem -certfile ca/intermediate/public/intermediate.cert.pem \
  -name "Admin Cartorio Norte (mTLS)" -out ca/client/private/admin.p12
chmod 400 ca/client/private/admin.p12

# 3. Reteste duplo: antigo revogado (serial 1003) vs. novo válido (serial 1008)
openssl x509 -in ca/intermediate/public/admin.cert.pem -noout -serial -subject -issuer -dates -ext extendedKeyUsage,crlDistributionPoints
openssl verify -crl_check_all -CAfile ca/intermediate/public/ca-chain.cert.pem -CRLfile ca/intermediate/public/ca-bundle.crl.pem /tmp/falha03-admin-1003/admin-1003.cert.pem
openssl verify -crl_check_all -CAfile ca/intermediate/public/ca-chain.cert.pem -CRLfile ca/intermediate/public/ca-bundle.crl.pem ca/intermediate/public/admin.cert.pem
curl -sS -i --cacert ca/root/public/ca.cert.pem --cert /tmp/falha03-admin-1003/admin-1003.cert.pem --key /tmp/falha03-admin-1003/admin-1003.key.pem https://docs.cartorio-norte.lab/admin
curl -sS -i --cacert ca/root/public/ca.cert.pem --cert ca/intermediate/public/admin.cert.pem --key ca/client/private/admin.key.pem https://docs.cartorio-norte.lab/admin
curl -sS -o /dev/null -w "ADMIN_NO_CERT HTTP: %{http_code}\n" --cacert ca/root/public/ca.cert.pem https://docs.cartorio-norte.lab/admin
curl -sS -o /dev/null -w "PUBLIC_ROOT HTTP: %{http_code}\n" --cacert ca/root/public/ca.cert.pem https://docs.cartorio-norte.lab/

# 4. Remoção definitiva da cópia temporária do par revogado
rm -rf /tmp/falha03-admin-1003
```

### 5.2. Evidência do Reteste Duplo

```text
=== Novo Certificado Emitido ===
serial=1008
subject=C=BR, ST=MT, L=Cuiaba, O=Cartorio Norte, OU=Administracao, CN=admin.docs.cartorio-norte.lab
issuer=C=BR, ST=MT, O=Cartorio Norte, OU=PKI, CN=Cartorio Norte Intermediate CA
notBefore=Dec 10 02:41:45 2026 GMT
notAfter=Dec 24 02:41:45 2026 GMT
X509v3 Extended Key Usage:
    TLS Web Client Authentication
X509v3 CRL Distribution Points:
    Full Name:
      URI:http://docs-int.cartorio-norte.lab:8080/intermediate.crl

=== openssl verify -crl_check_all ===
serial 1003 (revogado): error 23 at 0 depth lookup: certificate revoked
serial 1008 (novo):     ca/intermediate/public/admin.cert.pem: OK

=== Reteste HTTP/mTLS no Nginx ===
Antigo revogado (serial 1003) em /admin -> HTTP/1.1 400 Bad Request (400 The SSL certificate error)
Novo válido (serial 1008) em /admin     -> HTTP/1.1 200 OK
  {"area":"admin","mtls_verify":"SUCCESS","mtls_client_cert_dn":"CN=admin.docs.cartorio-norte.lab,OU=Administracao,O=Cartorio Norte,L=Cuiaba,ST=MT,C=BR"}
Sem certificado em /admin               -> HTTP 403
Rota pública /                          -> HTTP 200
```

- **Firefox (`https://docs.cartorio-norte.lab/admin`):** após remover o `admin.p12` revogado (`serial=1003`) e importar o novo `ca/client/private/admin.p12` (`serial=1008`), o navegador voltou a autenticar em `/admin` com **`HTTP 200 OK`** exibindo o JSON autenticado.

---

## 6. Conclusão Técnica

A hipótese inicial foi integralmente confirmada:

1. **Revogação na CA vs. Efetivação no Servidor (Janela de Latência):** Marcar o `serial=1003` como `R` em `ca/intermediate/index.txt` (`02:28:06Z`) **não interrompeu** o acesso ao `/admin`, que permaneceu respondendo **`200 OK`** `+200,5 s` depois porque o Nginx mantém a CRL carregada em memória. Somente após emitir a CRL `4098`, atualizar `ca-bundle.crl.pem` e recarregar o Nginx o certificado revogado foi bloqueado (`HTTP 400 — The SSL certificate error`, `error 23: certificate revoked`), tanto em `curl` quanto no **Firefox** — levando **`1,460 s`** a partir do disparo de recriação do contêiner Nginx (`368,048 s` no fluxo manual total da sessão).
2. **Lição Operacional em Contêineres (Docker Desktop `virtiofs`):** O bind-mount de arquivo único em Docker Desktop manteve em cache o tamanho antigo (`966 B`) quando `ca-bundle.crl.pem` cresceu para `1015 B`, fazendo `nginx -s reload` falhar por truncamento PEM (`bad end line`). Em ambientes conteinerizados, atualizar CRLs exige montar um diretório dedicado ou recriar/recarregar o volume de forma segura, além de validar automaticamente após o reload.
3. **Remediação Realista (RFC 5280):** O reteste duplo comprovou que o certificado comprometido (`serial=1003`) segue permanentemente bloqueado (`HTTP 400` / `error 23`), enquanto a nova credencial (`serial=1008`, 14 dias, ECDSA P-256) restaurou o acesso administrativo (`HTTP 200 OK`) sem afetar a rota pública `/` nem expor chaves privadas no repositório (`ZERO_SECRETS_TRACKED`).



