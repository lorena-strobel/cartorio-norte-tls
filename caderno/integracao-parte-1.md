# Caderno de Laboratório - Checkpoint de Integração (Parte 1 Estável)

## 1. Identificação

- **Marco:** Checkpoint de Integração — Parte 1 Completa (Etapas 1 a 8)
- **Data:** 09/12/2026
- **Horário:** 20:20–20:42
- **Autores:** Mateus de Souza Arruda (Pessoa A — Trilha A) e Lorena Strobel Campos (Pessoa B — Trilha B)
- **Disciplina:** Segurança de Sistemas de Computação (IFMT)
- **Professor:** Ruy de Oliveira
- **Ficha Designada:** **Ficha 04** (`docs.cartorio-norte.lab`)

---

## 2. Hipótese (escrita antes da execução)

Ao conectar o proxy reverso **Nginx (`nginx:alpine`, TLS 1.3 exclusivo, `X25519`, HSTS e mTLS + CRL full-chain)** à aplicação **FastAPI (`app/Dockerfile`, porta interna `8000` não exposta ao host)** via `servidor/docker-compose.yml`, montando a chave mestra externa (`../cartorio-norte-secrets/master.key`) em modo somente leitura (`:ro`), injetando `HMAC_SECRET_KEY` via `servidor/.env` fora do Git e persistindo `app/storage/` (SQLite + objetos `.enc`):
1. Todas as rotas públicas (`/`, `/health`, `/docs`, `/register`, `/login`, `/me`, `/logout`, `/upload`, `/download/{file_id}`) funcionarão ponta a ponta sobre **HTTPS TLS 1.3** com `Strict-Transport-Security: max-age=31536000`.
2. O cookie `session_token` emitido no `POST /login` trafegará sobre TLS 1.3 com `HttpOnly`, `Secure`, `SameSite=Lax` e `Max-Age=3600` (fechando a evidência final da Etapa 7 no Firefox), sendo rejeitado (`401`) se adulterado em 1 caractere e limpo com as mesmas flags no `POST /logout`.
3. O upload com nome contendo aspas terá o cabeçalho `Content-Disposition` sanitizado, o download legítimo restaurará os bytes exatos e a adulteração de 1 byte em disco falhará com `409 Conflict` (`InvalidTag`).
4. A rota `/admin` rejeitará (`403`) requisições sem certificado de cliente mesmo com cabeçalhos `X-Client-Verify` forjados (anti-spoofing), e responderá `200 OK` com o JSON do FastAPI quando autenticada via mTLS (`admin.cert.pem` / `admin.p12`).

---

## 3. Alterações Integradas

1. **Hardening de `app/` (Commit `8a5167a`):**
   - Sanitização de `filename` em `POST /upload` e `GET /download/{file_id}` (`Content-Disposition`).
   - Inclusão de `httponly=True, secure=COOKIE_SECURE, samesite="lax"` no `response.delete_cookie` de `POST /logout`.
   - Defesa em profundidade em `GET /admin` rejeitando com `403` caso `X-Client-Verify != "SUCCESS"`.
   - Persistência de `DATABASE_PATH=/srv/app/storage/cartorio.db` em `app/Dockerfile` e remoção do `app/.gitkeep` obsoleto.
2. **Integração Docker Compose + Nginx (Commit `22154cb`):**
   - Adição do serviço `app` (`cartorio-norte-app`, sem `ports:` expostas ao host, KEK montada em `/run/secrets/master.key:ro`) e `servidor/.env.example`.
   - Configuração de `proxy_pass http://app:8000` em `/` e `/admin` no `servidor/nginx.conf`, sobrescrevendo `X-Client-Verify` e `X-Client-Cert-DN` (impedindo spoofing em rotas públicas).

---

## 4. Comandos Executados

```bash
# 1. Segredos locais fora do repositório e build/subida da stack integrada
mkdir -p ../cartorio-norte-secrets app/storage && chmod 700 ../cartorio-norte-secrets
python3 -c "import secrets; open('../cartorio-norte-secrets/master.key', 'w').write(secrets.token_hex(32))" && chmod 400 ../cartorio-norte-secrets/master.key
python3 -c "import secrets; open('servidor/.env', 'w').write('HMAC_SECRET_KEY=' + secrets.token_hex(32) + '\n')" && chmod 600 servidor/.env
docker compose -f servidor/docker-compose.yml up -d --build --force-recreate

# 2. Auditoria de containers, portas e volumes :ro
docker ps --filter name=cartorio-norte --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
docker inspect cartorio-norte-app --format '{{range .Mounts}}{{.Destination}} RW={{.RW}}{{"\n"}}{{end}}'

# 3. Fluxo ponta a ponta em HTTPS TLS 1.3 (senhas sintéticas mascaradas)
curl -sS --cacert ca/root/public/ca.cert.pem https://docs.cartorio-norte.lab/
curl -sS --cacert ca/root/public/ca.cert.pem https://docs.cartorio-norte.lab/health
curl -sS --cacert ca/root/public/ca.cert.pem -X POST https://docs.cartorio-norte.lab/register -H "Content-Type: application/json" -d '{"username":"escrevente_int","password":"[REDACTED]"}'
curl -sS -D /tmp/login_hdr.txt -c /tmp/cookies_int.txt --cacert ca/root/public/ca.cert.pem -X POST https://docs.cartorio-norte.lab/login -H "Content-Type: application/json" -d '{"username":"escrevente_int","password":"[REDACTED]"}'
curl -sS -b /tmp/cookies_int.txt --cacert ca/root/public/ca.cert.pem https://docs.cartorio-norte.lab/me
# + teste de token adulterado em 1 caractere (esperado: 401)

# 4. Upload com aspas no nome, download AEAD e adulteração de 1 byte em disco
echo "Certidao integrada Cartorio Norte - protocolo 2026-INT" > /tmp/doc_int.txt
curl -sS -b /tmp/cookies_int.txt --cacert ca/root/public/ca.cert.pem -X POST https://docs.cartorio-norte.lab/upload -F 'file=@/tmp/doc_int.txt;filename=certidao"teste.txt'
curl -sS -i -b /tmp/cookies_int.txt --cacert ca/root/public/ca.cert.pem https://docs.cartorio-norte.lab/download/<FILE_ID>
# + inversão de 1 bit no offset 20 de app/storage/<FILE_ID>.enc e novo GET /download (esperado: 409)

# 5. /admin: teste anti-spoofing (403) vs. mTLS legítimo (200 JSON FastAPI) e /logout
curl -sS -i --cacert ca/root/public/ca.cert.pem -H "X-Client-Verify: SUCCESS" -H "X-Client-Cert-DN: CN=falso" https://docs.cartorio-norte.lab/admin
curl -sS -i --cacert ca/root/public/ca.cert.pem --cert ca/intermediate/public/admin.cert.pem --key ca/client/private/admin.key.pem https://docs.cartorio-norte.lab/admin
curl -sS -i -b /tmp/cookies_int.txt --cacert ca/root/public/ca.cert.pem -X POST https://docs.cartorio-norte.lab/logout
```

---

## 5. Evidências

### 5.1. Containers, Isolamento de Portas e Volumes `:ro`

```text
700 ../cartorio-norte-secrets
400 ../cartorio-norte-secrets/master.key
600 servidor/.env

NAMES                  STATUS          PORTS
cartorio-norte-nginx   Up 43 seconds   0.0.0.0:80->80/tcp, [::]:80->80/tcp, 0.0.0.0:443->443/tcp, [::]:443->443/tcp, 0.0.0.0:8080->8080/tcp, [::]:8080->8080/tcp
cartorio-norte-app     Up 44 seconds   8000/tcp

/run/secrets/master.key RW=false
/srv/app/storage RW=true
```

### 5.2. Fluxo Ponta a Ponta via HTTPS TLS 1.3 (`curl`)

```text
=== / e /health ===
{"servico":"Cartório Norte — Portal de Documentos","dominio":"docs.cartorio-norte.lab","status":"operacional","docs":"/docs"}
{"status":"ok","dominio":"docs.cartorio-norte.lab","argon2id":{"memory_mib":512,"memory_kib":524288,"time_cost":2,"parallelism":2},"sessao":{"cookie_name":"session_token","cookie_secure":true,"samesite":"lax","ttl_seconds":3600,"hmac_configurado":true},"armazenamento":{"algoritmo":"AES-256-GCM (Envelope Encryption)","storage_dir":"/srv/app/storage","kek_configurada":true}}

=== /register, /login, Cookie Secure + HSTS e /me ===
{"mensagem":"Usuário cadastrado com sucesso.","username":"escrevente_int","tempo_hash_ms":801.3}
{"mensagem":"Login realizado com sucesso.","username":"escrevente_int","tempo_login_ms":815.6,"sessao_expira_em":"2026-12-10T01:23:02+00:00"}
HTTP/1.1 200 OK
set-cookie: session_token=eyJzdWIiOiJlc2NyZXZlbnRlX2ludCIsImV4cCI6MTc5Njg2NTc4Mn0.83f124718a056e4968488c1f503968683c1fed95222da96acd2f2101b7f9f69c; HttpOnly; Max-Age=3600; Path=/; SameSite=lax; Secure
Strict-Transport-Security: max-age=31536000
{"autenticado":true,"username":"escrevente_int","sessao_expira_em":"2026-12-10T01:23:02+00:00"}
Tampered token HTTP: 401

=== /upload (sanitização), /download AEAD (200) e tamper de 1 byte (409) ===
{"mensagem":"Arquivo cifrado e armazenado com sucesso.","file_id":"8385dbbb-f347-4171-a047-89317328f83a","filename":"certidao_22teste.txt","storage_path":"/srv/app/storage/8385dbbb-f347-4171-a047-89317328f83a.enc","algoritmo":"AES-256-GCM","tamanho_original_bytes":55,"tamanho_em_disco_bytes":83}
HTTP/1.1 200 OK
content-disposition: attachment; filename="certidao_22teste.txt"
Certidao integrada Cartorio Norte - protocolo 2026-INT
HTTP/1.1 409 Conflict
{"detail":"Falha de integridade: arquivo adulterado ou corrompido em disco (tag AEAD inválida)."}

=== /admin (anti-spoofing 403 vs. mTLS 200 JSON FastAPI) ===
HTTP/1.1 403 Forbidden
Acesso negado: certificado de cliente mTLS valido obrigatorio.
HTTP/1.1 200 OK
{"area":"admin","mtls_verify":"SUCCESS","mtls_client_cert_dn":"CN=admin.docs.cartorio-norte.lab,OU=Administracao,O=Cartorio Norte,L=Cuiaba,ST=MT,C=BR"}

=== /logout ===
HTTP/1.1 200 OK
set-cookie: session_token=""; expires=Thu, 10 Dec 2026 00:23:02 GMT; HttpOnly; Max-Age=0; Path=/; SameSite=lax; Secure
```

*(Nota técnica: no container Docker Desktop VM da máquina Linux, a calibração `m=512 MiB, t=2, p=2` registrou ~800 ms devido ao overhead de virtualização de memória do Docker Desktop, frente aos `400,0 ms` medidos bare-metal no hardware i7-1355U da Etapa 6.)*

### 5.3. Validação Manual no Navegador (Firefox sobre HTTPS TLS 1.3)

1. `https://docs.cartorio-norte.lab/docs` abriu com cadeado válido sem alertas de segurança.
2. `POST /login` com o usuário sintético `escrevente_int` retornou `200 OK`.
3. **DevTools → Armazenamento → Cookies (`https://docs.cartorio-norte.lab`):** confirmado `session_token` com `HttpOnly: true`, `Secure: true`, `SameSite: "Lax"` e expiração `+1 hora` (`Thu, 10 Dec 2026 00:36:17 GMT`).
4. `https://docs.cartorio-norte.lab/admin` (com `admin.p12` selecionada) retornou `200 OK` com o JSON `{"area": "admin", "mtls_verify": "SUCCESS", "mtls_client_cert_dn": "CN=admin.docs.cartorio-norte.lab,OU=Administracao,O=Cartorio Norte,L=Cuiaba,ST=MT,C=BR"}`.

---

## 6. Conclusão Técnica

A hipótese foi integralmente confirmada: toda a **Parte 1 (Etapas 1 a 8)** opera de forma integrada em Docker sob **TLS 1.3 exclusivo (`X25519`, 3 suítes AEAD da Ficha 04, HSTS)**, com `cartorio-norte-app` isolado na rede interna Docker, segredos (`server.key.pem`, `master.key`, `servidor/.env`) fora do Git e montados em modo `:ro`, cookie `Secure`/`HttpOnly`/`SameSite=Lax` comprovado em HTTPS real no Firefox, Envelope Encryption AES-256-GCM íntegro e `/admin` protegido por mTLS + CRL full-chain + defesa contra spoofing de cabeçalho.

O repositório está pronto para merge em `main` e criação da tag estável **`v1.0-parte1`**, liberando o início paralelo da **Parte 2 (Falhas Controladas: `falha-1`..`falha-4` para Mateus e `falha-5`..`falha-7` para Lorena)**.
