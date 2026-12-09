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

---

## 7. Item 5 — Verificação no Navegador (Firefox) e Auditoria `testssl.sh`

### 7.1. Comandos Executados

```bash
# 1. Auditoria automatizada com testssl.sh (Docker) usando a CA Raiz da equipe
NGINX_IP=$(docker inspect -f '{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' cartorio-norte-nginx)
docker run --rm --network servidor_default \
  --add-host "docs.cartorio-norte.lab:${NGINX_IP}" \
  -v "$PWD/ca/root/public/ca.cert.pem:/ca.pem:ro" \
  drwetter/testssl.sh:3.2 --color 0 --quiet --add-ca /ca.pem \
  --protocols --cipher-per-proto --server-defaults --headers \
  https://docs.cartorio-norte.lab:443

# 2. Mapeamento local de nomes para validação no navegador (Firefox)
echo "127.0.0.1 docs.cartorio-norte.lab docs-int.cartorio-norte.lab" | sudo tee -a /etc/hosts
```

### 7.2. Evidência — `testssl.sh` (zero desvios da Ficha 04)

```text
 Start 2026-12-09 00:00:36        -->> 172.19.0.2:443 (docs.cartorio-norte.lab) <<--

 Testing protocols via sockets except NPN+ALPN 
 SSLv2      not offered (OK)
 SSLv3      not offered (OK)
 TLS 1      not offered
 TLS 1.1    not offered
 TLS 1.2    not offered
 TLS 1.3    offered (OK): final

 Testing server defaults (Server Hello) 
 Signature Algorithm          ECDSA with SHA256
 Server key size              EC 256 bits (curve P-256)
 Server key usage             Digital Signature
 Server extended key usage    TLS Web Server Authentication
 Common Name (CN)             docs.cartorio-norte.lab 
 subjectAltName (SAN)         docs.cartorio-norte.lab
                              docs-int.cartorio-norte.lab FD00:0:0:0:0:0:0:20 
 Trust (hostname)             Ok via SAN and CN (same w/o SNI)
 Chain of trust               Ok   
 Certificate Validity (UTC)   expires < 60 days (59) (2026-12-08 23:01 --> 2027-02-06 23:01)
 Certificate Revocation List  http://docs-int.cartorio-norte.lab:8080/intermediate.crl
 Certificates provided        2
 Issuer                       Cartorio Norte Intermediate CA (Cartorio Norte from BR)

 Testing HTTP header response @ "/" 
 HTTP Status Code             200 OK
 Strict Transport Security    365 days=31536000 s, just this domain

 Testing ciphers per protocol via OpenSSL plus sockets against the server, ordered by encryption strength 
SSLv2:   -
SSLv3:   -
TLSv1:   -
TLSv1.1: -
TLSv1.2: -
TLSv1.3:
 x1302   TLS_AES_256_GCM_SHA384            ECDH 253   AESGCM      256
 x1303   TLS_CHACHA20_POLY1305_SHA256      ECDH 253   ChaCha20    256
 x1301   TLS_AES_128_GCM_SHA256            ECDH 253   AESGCM      128
```

### 7.3. Evidência — Validação no Navegador (Firefox)

1. **Instalação da CA Raiz:** `ca/root/public/ca.cert.pem` importada em *Configurações → Privacidade e Segurança → Certificados → Autoridades* (*"Confiar nesta CA para identificar sites"*), sem desativar verificações TLS/certificado do navegador.
2. **Acesso público (`https://docs.cartorio-norte.lab/`):** cadeado válido exibido sem nenhum alerta de segurança, retornando `200 OK` com o corpo `"Cartorio Norte TLS - Servidor operacional"`.
3. **Acesso a `/admin` sem certificado de cliente (`https://docs.cartorio-norte.lab/admin`):** bloqueado com `403 Forbidden` e mensagem `"Acesso negado: certificado de cliente mTLS valido obrigatorio."`.
4. **Acesso a `/admin` com mTLS (`ca/client/private/admin.p12`):** após importar `admin.p12` em *Seus certificados* (mediante senha) e selecionar `Admin Cartorio Norte (mTLS)` no diálogo do Firefox, a rota respondeu `200 OK` com `"Area administrativa autenticada via mTLS: CN=admin.docs.cartorio-norte.lab,OU=Administracao,O=Cartorio Norte,L=Cuiaba,ST=MT,C=BR"`.

---

## 8. Conclusão Técnica

A hipótese inicial foi integralmente confirmada:
1. **Isolamento em Docker (`:ro`):** O container `cartorio-norte-nginx` (`nginx:alpine`, `nginx/1.31.10`) opera com todos os 6 volumes de configuração, chave do servidor, certificados e CRLs em modo somente leitura (`RW=false`), sem nunca expor chaves privadas das CAs Raiz ou Intermediária ao container.
2. **Conformidade estrita com a Ficha 04:** Validada tanto por `openssl s_client` quanto por `drwetter/testssl.sh:3.2` — exclusivamente **TLS 1.3** (`SSLv2`, `SSLv3`, `TLS 1.0`, `TLS 1.1` e `TLS 1.2` recusados), exclusivamente curva **`X25519`** (`ECDH 253`, com `P-256` recusada via `alert number 40`) e exatamente as 3 suítes AEAD da Ficha 04 (`TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`), além de assinatura `ECDSA with SHA256` (`P-256`) e cadeia de 2 certificados (`Chain of trust: Ok`).
3. **HSTS e publicação da CRL:** Cabeçalho `Strict-Transport-Security: max-age=31536000` presente em todas as respostas HTTPS (incluindo `403` em `/admin`), redirecionamento `301` na porta `80` → HTTPS e publicação HTTP dedicada da CRL (`application/pkix-crl`) preservada na porta `8080`.
4. **mTLS + CRL full-chain em `/admin` e validação no navegador:** Com `ca-bundle.crl.pem` (`intermediate.crl.pem` + `ca.crl.pem`, mantendo a chave da Raiz offline fora do repo), o Nginx valida a cadeia completa contra revogação (`X509_V_FLAG_CRL_CHECK_ALL`), barrando acessos sem certificado (`403`) ou revogados (`error 23`) e autenticando o administrador (`admin.p12`) tanto via `curl` quanto no Firefox com a CA Raiz instalada sem desativar verificações.
5. **Critério de Verificação da Etapa 5:** Atendido integralmente (*"s_client mostra TLS 1.3; -tls1_2 é recusado; testssl.sh sem desvios da ficha"*), encerrando todo o **Bloco A (Etapas 2 → 3 → 4 → 5)** pronto para o **Checkpoint de Integração** com a aplicação FastAPI da Pessoa B (Lorena).






