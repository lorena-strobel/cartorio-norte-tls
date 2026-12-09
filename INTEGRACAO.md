# Alinhamento da Dupla e Guia de Continuidade (Pós-Etapa 5 → Etapas 6–8)

Este guia resume o estado atual da **Trilha A (Etapas 1 a 5)**, define o **contrato de integração** para a **Trilha B (Etapas 6 a 8 — Lorena)** e traz o passo a passo exato para reproduzir o ambiente da Etapa 5 em outra máquina (tanto para testes de integração quanto para a arguição oral).

> **Referência obrigatória:** Ficha 04 (`docs.cartorio-norte.lab`) conforme o enunciado oficial do professor e o [README.md](README.md).

---

## 1. Estado Atual do Projeto (Etapas 1 a 5 Concluídas)

Após o merge da branch `etapa-05` em `main`, o repositório contém toda a infraestrutura PKI e o servidor web configurados e verificados:

| Etapa | O que já está pronto no Git | Verificação concluída |
| :--- | :--- | :--- |
| **Etapa 1** | Estrutura (`ca/`, `servidor/`, `app/`, `caderno/`), `.gitignore`, `README.md` e `caderno/etapa-01.md` | Zero chaves/segredos no Git |
| **Etapa 2** | `ca/root/openssl.cnf`, `ca/intermediate/openssl.cnf`, `ca/root/public/ca.cert.pem` (8a), `ca/intermediate/public/intermediate.cert.pem` (4a, `pathlen:0`), `caderno/etapa-02.md` | `openssl x509 -text` + `openssl verify: OK`; chave da Raiz offline fora do repo |
| **Etapa 3** | `server.cert.pem` (60d, SANs `docs.cartorio-norte.lab`, `docs-int.cartorio-norte.lab`, IPv6 `fd00::20`, `serverAuth`), `admin.cert.pem` (14d, `clientAuth`), `server.chain.pem`, `caderno/etapa-03.md` | `openssl verify: OK` para servidor, cadeia e cliente; `admin.p12` com senha local |
| **Etapa 4** | `intermediate.crl.pem` e `intermediate.crl` (DER, 7 dias, `CRL Number: 4097` com serial descartável `1004` revogado), CDP `http://docs-int.cartorio-norte.lab:8080/intermediate.crl`, `caderno/etapa-04.md` | `openssl crl -text` + `openssl verify -crl_check` rejeita descartável (`error 23`) e aceita servidor/admin |
| **Etapa 5** | `servidor/docker-compose.yml`, `servidor/nginx.conf` (`nginx:alpine`), `ca/root/public/ca.crl.pem`, `ca-chain.cert.pem`, `ca-bundle.crl.pem`, `caderno/etapa-05.md` | Volumes `:ro`, somente TLS 1.3 + `X25519` + 3 suítes Ficha 04, HSTS, mTLS + CRL em `/admin`, Firefox sem avisos e `testssl.sh` sem desvios |

> **Observação sobre validade da CRL:** A CRL atual da Intermediária vence em **15/12/2026** (`Next Update`). Caso os testes de integração ou arguição ocorram após essa data, basta regenerá-la com `openssl ca -gencrl` e atualizar `ca-bundle.crl.pem`.

---

## 2. Alinhamento para a Trilha B (Lorena — Etapas 6, 7 e 8)

### 2.1. Você precisa das chaves privadas da CA/Servidor agora?
**Não.** Para implementar e testar localmente as **Etapas 6, 7 e 8** em FastAPI, nenhuma chave privada da PKI é necessária. Os únicos segredos da aplicação são a **chave HMAC** (Etapa 7) e a **chave mestra KEK** (Etapa 8), gerados localmente fora do Git (em `.env` / diretório externo).

### 2.2. Contrato de Integração (Nginx ↔ FastAPI)

Definido em conjunto para plugarmos a aplicação atrás do Nginx sem retrabalho:

| Item | Definição Combinada |
| :--- | :--- |
| **Proxy reverso (Pessoa A)** | **Nginx (`nginx:alpine`)** em `servidor/docker-compose.yml` (`https://docs.cartorio-norte.lab`) |
| **Aplicação (Pessoa B)** | **FastAPI + Uvicorn** em `app/`, ouvindo em `0.0.0.0:8000` (com `app/Dockerfile` pronto para entrar no Compose como serviço `app`) |
| **Rotas canônicas** | `GET /` (status/home) · `POST /register` e `POST /login` (Etapa 6) · `POST /upload` e `GET /download/{file_id}` (Etapa 8) · `GET /admin` (protegida por mTLS + CRL no Nginx) |
| **Cabeçalhos mTLS em `/admin`** | Na integração, o Nginx exigirá `$ssl_client_verify = SUCCESS` antes do `proxy_pass http://app:8000` e encaminhará `X-Client-Verify` e `X-Client-Cert-DN` para a aplicação |
| **Variáveis de ambiente (fora do Git)** | `HMAC_SECRET_KEY` (chave HMAC-SHA-256 da Etapa 7) e `MASTER_KEK_PATH` ou `MASTER_KEK_HEX` (KEK externa da Etapa 8) |
| **Armazenamento cifrado local** | `app/storage/` (já bloqueado no `.gitignore`) |
| **Branches e Caderno** | Uma branch por etapa (`etapa-06`, `etapa-07`, `etapa-08`) a partir de `main`, registrando `caderno/etapa-06.md`, `caderno/etapa-07.md` e `caderno/etapa-08.md` (hipótese antes → comandos → evidências reais → conclusão) |

### 2.3. Parâmetros Obrigatórios da Ficha 04 na Trilha B

- **Etapa 6 (Login e Argon2id):** biblioteca `argon2-cffi`, script de benchmark com **≥ 20 combinações** de `t`, `m` (**≤ 512 MiB**) e `p` (**≤ 2 threads**) calibrado para **~400 ms** no hardware da equipe; salt aleatório e parâmetros embutidos no hash; registrar tabela de medições e specs de hardware em `caderno/etapa-06.md`.
- **Etapa 7 (Sessão):** cookie com `Secure`, `HttpOnly`, `SameSite` e expiração; token (usuário + expiração) assinado com `HMAC-SHA-256` usando `HMAC_SECRET_KEY` e validado com `hmac.compare_digest`.
  - **Trava da Etapa 7:** é possível desenvolver e testar tudo localmente em HTTP (deixando a flag `Secure` configurável por env se necessário no dev local), mas a **evidência final dos atributos do cookie `Secure` no navegador** fecha no **Checkpoint de Integração** atrás do Nginx HTTPS (`https://docs.cartorio-norte.lab`).
- **Etapa 8 (Dados em repouso):** DEK aleatória de 256 bits por upload, cifragem AEAD (`AES-256-GCM`) com nonce novo por operação (salvando nonce + cifrado + tag), DEK cifrada com a KEK mantida fora do repositório; no download, verificar a tag antes de entregar qualquer byte (alterar 1 byte em disco deve falhar).

---

## 3. Como Ficar Exatamente no Mesmo Estado Pós-Etapa 5 na Sua Máquina

> **Atenção (opcional para iniciar as Etapas 6–8):** para começar a desenvolver a Trilha B agora, **basta fazer o Passo 1 abaixo e seguir a Seção 2** — você **não** precisa executar os Passos 2 a 5 antes das Etapas 6–8 (use-os somente se quiser subir o Nginx na sua máquina na integração ou no treino para a arguição oral).

### Passo 1 — Atualizar o repositório local

```bash
git checkout main
git pull origin main
```

### Passo 2 — Mapear os domínios da Ficha 04 em `/etc/hosts`

```bash
echo "127.0.0.1 docs.cartorio-norte.lab docs-int.cartorio-norte.lab" | sudo tee -a /etc/hosts
```

### Passo 3 — Instalar a CA Raiz no Firefox (sem desativar verificações)

1. Abra `about:preferences#privacy` → **Certificados** → **Ver Certificados...**
2. Na aba **Autoridades**, clique em **Importar...**, selecione `ca/root/public/ca.cert.pem` e marque **"Confiar nesta CA para identificar sites"**.

### Passo 4 — Escolher como subir o Nginx localmente (quando precisar rodar o servidor)

Como chaves privadas **nunca** entram no Git (regra do enunciado), o container `servidor/docker-compose.yml` precisa dos arquivos privados locais em `ca/server/private/` (para o Nginx subir) e `ca/client/private/` (para testar `/admin`). Existem **dois caminhos**:

#### Caminho A — Espelhar a PKI oficial da equipe (recomendado para Integração e Arguição)
Receba do Mateus **presencialmente / via pen drive no laboratório** (nunca por Git, WhatsApp ou nuvem) os arquivos privados correspondentes aos certificados públicos já versionados em `main`:
- **Mínimo para subir o Nginx e testar `/` + `/admin`:**
  - `ca/server/private/server.key.pem` (`chmod 700 ca/server/private && chmod 400 ca/server/private/server.key.pem`)
  - `ca/client/private/admin.key.pem` e `ca/client/private/admin.p12` (`chmod 700 ca/client/private && chmod 400 ca/client/private/admin.*`)
- **Somente se for emitir/revogar certificados da CA oficial (ex.: treino da Falha 3 na mesma PKI):**
  - `ca/intermediate/private/intermediate.key.pem`, `ca/intermediate/{index.txt,index.txt.attr,serial,crlnumber,newcerts/}`
  - `../cartorio-norte-root-ca-offline/ca.key.pem` e `ca/root/{index.txt,index.txt.attr,serial,crlnumber,newcerts/}` (apenas para a Falha 2)

Com `server.key.pem` no lugar, suba o servidor:

```bash
docker compose -f servidor/docker-compose.yml up -d
```

#### Caminho B — Reproduzir as Etapas 2–5 do zero com PKI local própria (treino para Arguição Oral)
Para cumprir a exigência da Seção 8 (*"Todos devem ter executado cada etapa"*) sem precisar copiar chaves do colega:
1. Crie uma branch descartável local (`git checkout -b treino-pki-lorena`).
2. Execute na ordem os comandos exatos registrados em:
   - `caderno/etapa-02.md` (CA Raiz + Intermediária + isolamento offline)
   - `caderno/etapa-03.md` (Servidor + Cliente mTLS `.p12` + cadeia)
   - `caderno/etapa-04.md` (CRL PEM/DER + CDP + teste descartável)
   - `caderno/etapa-05.md` (`ca.crl.pem` + `ca-bundle.crl.pem` + `docker compose -f servidor/docker-compose.yml up -d`)
3. Não faça push dessa branch de treino (para manter única a PKI oficial da equipe em `main`).

### Passo 5 — Validar que o ambiente está idêntico ao pós-Etapa 5

```bash
# 1. Confirmar volumes somente leitura (:ro)
docker inspect cartorio-norte-nginx --format '{{range .Mounts}}{{.Destination}} RW={{.RW}}{{"\n"}}{{end}}'

# 2. TLS 1.3 + X25519 aceito; TLS 1.2 e P-256 recusados
openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab -CAfile ca/root/public/ca.cert.pem -tls1_3 -groups X25519 </dev/null
openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab -tls1_2 </dev/null
openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab -tls1_3 -groups P-256 </dev/null

# 3. HSTS, redirect 80->443, CRL HTTP :8080 e mTLS em /admin
curl -sSI http://docs.cartorio-norte.lab/
curl -sSI --cacert ca/root/public/ca.cert.pem https://docs.cartorio-norte.lab/
curl -sSfI http://docs-int.cartorio-norte.lab:8080/intermediate.crl
curl -sS -i --cacert ca/root/public/ca.cert.pem https://docs.cartorio-norte.lab/admin
curl -sS -i --cacert ca/root/public/ca.cert.pem --cert ca/intermediate/public/admin.cert.pem --key ca/client/private/admin.key.pem https://docs.cartorio-norte.lab/admin

# 4. Auditoria testssl.sh via Docker (sem instalar nada no host)
NGINX_IP=$(docker inspect -f '{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' cartorio-norte-nginx)
docker run --rm --network servidor_default \
  --add-host "docs.cartorio-norte.lab:${NGINX_IP}" \
  -v "$PWD/ca/root/public/ca.cert.pem:/ca.pem:ro" \
  drwetter/testssl.sh:3.2 --color 0 --quiet --add-ca /ca.pem \
  --protocols --cipher-per-proto --server-defaults --headers \
  https://docs.cartorio-norte.lab:443
```

No **Firefox**: importe `ca/client/private/admin.p12` em *Seus certificados* e confirme cadeado válido em `https://docs.cartorio-norte.lab/` (`200 OK`) e autenticação mTLS em `https://docs.cartorio-norte.lab/admin` (`200 OK` exibindo `CN=admin.docs.cartorio-norte.lab`).

---

## 4. Próximo Marco Conjunto — Checkpoint de Integração (Antes da Parte 2)

Assim que a Lorena concluir as **Etapas 6, 7 e 8**:
1. Adicionar o serviço `app` (`FastAPI` na porta `8000`) ao `servidor/docker-compose.yml` e configurar `proxy_pass http://app:8000;` em `servidor/nginx.conf` (preservando mTLS + CRL em `/admin`).
2. Validar o fluxo ponta a ponta em `https://docs.cartorio-norte.lab`: cadastro/login Argon2id (~400 ms) → evidência final do cookie `Secure`/`HttpOnly`/`SameSite` da Etapa 7 → upload/download AEAD → `/admin` com mTLS.
3. Salvar a versão estável da Parte 1 em `main` (commit + tag, ex.: `v1.0-parte1`) — **somente depois disso** iniciar em paralelo as branches de falhas (`falha-1`..`falha-4` para Mateus; `falha-5`..`falha-7` para Lorena).
