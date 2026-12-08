# Caderno de Laboratório - Etapa 05: Servidor Web (Nginx em Docker)

## 1. Identificação

- **Etapa:** 05 — Servidor Web Seguro (Nginx em Docker, TLS 1.3 exclusivo, `X25519`, HSTS, mTLS + CRL em `/admin`, Navegador e `testssl.sh`)
- **Data:** 08/12/2026
- **Horário:** 19:47
- **Autor:** Mateus de Souza Arruda (Pessoa A — Trilha A)
- **Disciplina:** Segurança de Sistemas de Computação (IFMT)
- **Professor:** Ruy de Oliveira
- **Ficha Designada:** **Ficha 04**

---

## 2. Hipótese (escrita antes da execução)

Ao executar o **Nginx (`nginx:alpine`)** em Docker montando apenas `server.chain.pem`, `server.key.pem`, `ca-chain.cert.pem`, `ca-bundle.crl.pem`, `intermediate.crl` e `nginx.conf` em volumes somente leitura (`:ro`), restringindo explicitamente `ssl_protocols TLSv1.3`, `ssl_ecdh_curve X25519` e as 3 suítes AEAD da Ficha 04, ativando HSTS (`max-age=31536000`) com redirecionamento HTTP→HTTPS na porta `80` e exigindo mTLS com validação de CRL (`ssl_verify_client optional` + `ssl_crl`) na rota `/admin`:
1. `docker inspect` comprovará que todas as montagens de chave e certificado estão em modo somente leitura (`RW=false`).
2. `openssl s_client -tls1_3 -groups X25519` concluirá o handshake com `Verify return code: 0 (ok)`, enquanto `-tls1_2` e `-tls1_3 -groups P-256` serão recusados.
3. Requisições HTTP na porta `80` receberão `301` para HTTPS e respostas HTTPS trarão `Strict-Transport-Security: max-age=31536000`, preservando a CRL HTTP na porta `8080`.
4. `/` responderá `200 OK` sem certificado de cliente, `/admin` retornará `403` sem certificado e `200 OK` com o certificado de administrador (`admin.cert.pem`/`admin.p12`), enquanto certificados revogados falharão na validação CRL.
5. Com a CA Raiz instalada no Firefox (sem desativar verificações), `https://docs.cartorio-norte.lab/` exibirá cadeado válido e `testssl.sh` não apontará desvios em relação à Ficha 04.

---

## 3. Item 1 — Nginx em Docker com Chaves em Volumes Somente Leitura (`:ro`)

### 3.1. Comandos Executados

```bash
git checkout -b etapa-05
docker compose -f servidor/docker-compose.yml up -d
docker ps --filter name=cartorio-norte-nginx --format "table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}"
docker inspect cartorio-norte-nginx --format '{{range .Mounts}}{{.Destination}} RW={{.RW}}{{"\n"}}{{end}}'
curl -sS -i --cacert ca/root/public/ca.cert.pem --resolve docs.cartorio-norte.lab:443:127.0.0.1 https://docs.cartorio-norte.lab/
curl -sSfI --resolve docs-int.cartorio-norte.lab:8080:127.0.0.1 http://docs-int.cartorio-norte.lab:8080/intermediate.crl
```

### 3.2. Evidência

```text
NAMES                  IMAGE          STATUS                  PORTS
cartorio-norte-nginx   nginx:alpine   Up Less than a second   0.0.0.0:80->80/tcp, [::]:80->80/tcp, 0.0.0.0:443->443/tcp, [::]:443->443/tcp, 0.0.0.0:8080->8080/tcp, [::]:8080->8080/tcp

# Volumes montados (todos somente leitura):
/etc/nginx/certs/server.chain.pem RW=false
/etc/nginx/certs/server.key.pem RW=false
/etc/nginx/conf.d/default.conf RW=false
/usr/share/nginx/crl/intermediate.crl RW=false

# HTTPS :443 (validado com a CA Raiz):
HTTP/1.1 200 OK
Server: nginx/1.31.10
Date: Tue, 08 Dec 2026 23:47:43 GMT
Content-Type: text/plain
Content-Length: 42
Connection: keep-alive

Cartorio Norte TLS - Servidor operacional

# CRL HTTP :8080:
HTTP/1.1 200 OK
Server: nginx/1.31.10
Date: Tue, 08 Dec 2026 23:47:43 GMT
Content-Type: application/pkix-crl
Content-Length: 334
```

---

## 4. Item 2 — Somente TLS 1.3, Curva `X25519` e Suítes da Ficha 04

### 4.1. Comandos Executados

```bash
docker compose -f servidor/docker-compose.yml restart nginx
docker exec cartorio-norte-nginx nginx -t

# 1. TLS 1.3 + X25519 (esperado: aceito)
openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab -CAfile ca/root/public/ca.cert.pem -tls1_3 -groups X25519 </dev/null

# 2. TLS 1.2 (esperado: recusado)
openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab -tls1_2 </dev/null

# 3. TLS 1.3 com curva P-256 fora da ficha (esperado: recusado)
openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab -tls1_3 -groups P-256 </dev/null

# 4. Teste individual das 3 suítes da Ficha 04
for cs in TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256; do
  openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab -CAfile ca/root/public/ca.cert.pem -tls1_3 -groups X25519 -ciphersuites "$cs" </dev/null
done
```

### 4.2. Evidência

```text
nginx: the configuration file /etc/nginx/nginx.conf syntax is ok
nginx: configuration file /etc/nginx/nginx.conf test is successful

=== 1. TLS 1.3 + X25519 (aceito) ===
Peer signing digest: SHA256
Peer signature type: ecdsa_secp256r1_sha256
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Verify return code: 0 (ok)

=== 2. TLS 1.2 (recusado) ===
error:0A00042E:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version:SSL alert number 70
New, (NONE), Cipher is (NONE)

=== 3. TLS 1.3 + P-256 (recusado) ===
error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:SSL alert number 40
New, (NONE), Cipher is (NONE)

=== 4. 3 Suítes da Ficha 04 ===
TLS_AES_128_GCM_SHA256 -> New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256 Verify return code: 0 (ok)
TLS_AES_256_GCM_SHA384 -> New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384 Verify return code: 0 (ok)
TLS_CHACHA20_POLY1305_SHA256 -> New, TLSv1.3, Cipher is TLS_CHACHA20_POLY1305_SHA256 Verify return code: 0 (ok)
```

---

## 5. Item 3 — HSTS e Redirecionamento HTTP → HTTPS

### 5.1. Comandos Executados

```bash
docker compose -f servidor/docker-compose.yml restart nginx
docker exec cartorio-norte-nginx nginx -t
curl -sSI --resolve docs.cartorio-norte.lab:80:127.0.0.1 http://docs.cartorio-norte.lab/
curl -sSI --cacert ca/root/public/ca.cert.pem --resolve docs.cartorio-norte.lab:443:127.0.0.1 https://docs.cartorio-norte.lab/
curl -sSfI --resolve docs-int.cartorio-norte.lab:8080:127.0.0.1 http://docs-int.cartorio-norte.lab:8080/intermediate.crl
```

### 5.2. Evidência

```text
=== HTTP :80 redirect ===
HTTP/1.1 301 Moved Permanently
Server: nginx/1.31.10
Date: Tue, 08 Dec 2026 23:49:16 GMT
Location: https://docs.cartorio-norte.lab/

=== HTTPS :443 HSTS ===
HTTP/1.1 200 OK
Server: nginx/1.31.10
Date: Tue, 08 Dec 2026 23:49:16 GMT
Content-Type: text/plain
Content-Length: 42
Strict-Transport-Security: max-age=31536000

=== CRL HTTP :8080 (sem HSTS) ===
HTTP/1.1 200 OK
Server: nginx/1.31.10
Content-Type: application/pkix-crl
Content-Length: 334
```

---

## 6. Item 4 — mTLS e Validação de CRL em `/admin`

### 6.1. Comandos Executados

```bash
# 1. CRL da CA Raiz (365 dias, chave permanece offline fora do repo) e bundles públicos
echo 1000 > ca/root/crlnumber
openssl ca -config ca/root/openssl.cnf \
  -keyfile ../cartorio-norte-root-ca-offline/ca.key.pem \
  -gencrl -out ca/root/public/ca.crl.pem
chmod 444 ca/root/public/ca.crl.pem

cat ca/intermediate/public/intermediate.cert.pem ca/root/public/ca.cert.pem \
  > ca/intermediate/public/ca-chain.cert.pem
cat ca/intermediate/public/intermediate.crl.pem ca/root/public/ca.crl.pem \
  > ca/intermediate/public/ca-bundle.crl.pem
chmod 444 ca/intermediate/public/ca-chain.cert.pem ca/intermediate/public/ca-bundle.crl.pem

# 2. Recriar container Nginx com bundles montados em :ro e validar mTLS + CRL
docker compose -f servidor/docker-compose.yml up -d --force-recreate
docker exec cartorio-norte-nginx nginx -t
docker inspect cartorio-norte-nginx --format '{{range .Mounts}}{{.Destination}} RW={{.RW}}{{"\n"}}{{end}}'

openssl verify -crl_check_all -CAfile ca/root/public/ca.cert.pem -untrusted ca/intermediate/public/intermediate.cert.pem -CRLfile ca/intermediate/public/ca-bundle.crl.pem ca/intermediate/public/admin.cert.pem
openssl verify -crl_check_all -CAfile ca/root/public/ca.cert.pem -untrusted ca/intermediate/public/intermediate.cert.pem -CRLfile ca/intermediate/public/ca-bundle.crl.pem ca/client/csr/descartavel.cert.pem

curl -sS -i --cacert ca/root/public/ca.cert.pem --resolve docs.cartorio-norte.lab:443:127.0.0.1 https://docs.cartorio-norte.lab/
curl -sS -i --cacert ca/root/public/ca.cert.pem --resolve docs.cartorio-norte.lab:443:127.0.0.1 https://docs.cartorio-norte.lab/admin
curl -sS -i --cacert ca/root/public/ca.cert.pem --cert ca/intermediate/public/admin.cert.pem --key ca/client/private/admin.key.pem --resolve docs.cartorio-norte.lab:443:127.0.0.1 https://docs.cartorio-norte.lab/admin
```

### 6.2. Evidência

```text
=== Mounts :ro ===
/etc/nginx/certs/ca-bundle.crl.pem RW=false
/etc/nginx/certs/ca-chain.cert.pem RW=false
/etc/nginx/certs/server.chain.pem RW=false
/etc/nginx/certs/server.key.pem RW=false
/etc/nginx/conf.d/default.conf RW=false
/usr/share/nginx/crl/intermediate.crl RW=false

=== openssl verify -crl_check_all (cadeia completa Raiz + Intermediária) ===
ca/intermediate/public/admin.cert.pem: OK
C=BR, ST=MT, L=Cuiaba, O=Cartorio Norte, OU=Teste Revogacao, CN=descartavel.docs.cartorio-norte.lab
error 23 at 0 depth lookup: certificate revoked
error ca/client/csr/descartavel.cert.pem: verification failed

=== GET / sem cert cliente (200 OK) ===
HTTP/1.1 200 OK
Strict-Transport-Security: max-age=31536000
Cartorio Norte TLS - Servidor operacional

=== GET /admin sem cert cliente (403 Forbidden) ===
HTTP/1.1 403 Forbidden
Strict-Transport-Security: max-age=31536000
Acesso negado: certificado de cliente mTLS valido obrigatorio.

=== GET /admin COM cert admin mTLS (200 OK) ===
HTTP/1.1 200 OK
Strict-Transport-Security: max-age=31536000
Area administrativa autenticada via mTLS: CN=admin.docs.cartorio-norte.lab,OU=Administracao,O=Cartorio Norte,L=Cuiaba,ST=MT,C=BR
```




