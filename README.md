# Servidor Web Seguro e Laboratório de Falhas Controladas — Cartório Norte (Ficha 04)

Projeto prático da disciplina de **Segurança de Sistemas de Computação (IFMT)**, desenvolvido em laboratório isolado com dados 100% sintéticos.  
O projeto consiste em construir um servidor web seguro fim a fim — com **PKI própria (CA Raiz offline + Intermediária)**, **HTTPS exclusivamente em TLS 1.3**, **mTLS com validação de CRL**, **autenticação com Argon2id calibrado**, **sessões assinadas com HMAC-SHA-256** e **cifragem AEAD em repouso (*Envelope Encryption*)** — e, a partir de uma baseline estável (`v1.0-parte1`), **injetar, observar, corrigir e retestar 7 falhas controladas**.

## Identificação

- **Equipe:** Lorena Strobel Campos (Pessoa B — Trilha B) e Mateus de Souza Arruda (Pessoa A — Trilha A)
- **Professor:** Ruy de Oliveira
- **Disciplina:** Segurança de Sistemas de Computação — Engenharia da Computação (IFMT)
- **Ficha de Configuração:** **Ficha 04** (`docs.cartorio-norte.lab`)
- **Tag estável da Parte 1:** `v1.0-parte1`

---

## Ficha de Configuração Atribuída (Ficha 04)

Todas as decisões de arquitetura, emissão de certificados, endurecimento de TLS e calibração criptográfica do repositório seguem estritamente os parâmetros da **Ficha 04** do enunciado oficial:

| Parâmetro | Especificação da Ficha 04 | Implementação Verificada no Projeto |
| :--- | :--- | :--- |
| **Domínio principal** | `docs.cartorio-norte.lab` | CN e SAN principal em `ca/intermediate/public/server.cert.pem` e `servidor/nginx.conf` |
| **SANs no certificado** | `docs.cartorio-norte.lab`<br>`docs-int.cartorio-norte.lab`<br>IPv6 `fd00::20` | `DNS:docs.cartorio-norte.lab`, `DNS:docs-int.cartorio-norte.lab`, `IP:FD00:0:0:0:0:0:0:20` (`ca/intermediate/openssl.cnf`) |
| **Validade dos certificados** | Raiz: **8 anos**<br>Intermediária: **4 anos**<br>Servidor: **60 dias**<br>Cliente (mTLS): **14 dias** | Raiz: `08/12/2026 → 08/12/2034` (`2922 d`)<br>Intermediária (`serial=1000`): `08/12/2026 → 08/12/2030` (`1461 d`, `pathlen:0`)<br>Servidor (`serial=1002`): `08/12/2026 → 06/02/2027` (`60 d`)<br>Cliente atual (`serial=1008`): `10/12/2026 → 24/12/2026` (`14 d`) |
| **Algoritmos de assinatura** | CAs: **ECDSA P-256**<br>Servidor e cliente: **ECDSA P-256** | Curva `prime256v1` (NIST P-256) e assinatura `ecdsa-with-SHA256` em toda a cadeia (Raiz, Intermediária, Servidor, Cliente e CRLs) |
| **Protocolo TLS** | **Somente TLS 1.3** | `ssl_protocols TLSv1.3;` no Nginx (`SSLv2`, `SSLv3`, `TLS 1.0`, `TLS 1.1` e `TLS 1.2` recusados — comprovado por `openssl s_client` e `testssl.sh`) |
| **Curvas (grupos ECDH)** | `X25519` | `ssl_ecdh_curve X25519;` (`P-256` recusada no handshake com `SSL alert 40`) |
| **Suítes de cifra TLS 1.3** | `TLS_AES_128_GCM_SHA256`<br>`TLS_AES_256_GCM_SHA384`<br>`TLS_CHACHA20_POLY1305_SHA256` | Configuradas via `ssl_conf_command Ciphersuites` e validadas individualmente via `s_client` e `testssl.sh` |
| **Argon2id (meta)** | **~400 ms** · memória máx. **512 MiB** · **2 threads** (hardware da equipe) | Calibrado em 24 combinações / 72 execuções (`Intel Core i7-1355U`, `15.63 GiB RAM`): **`m = 512 MiB` (`524288 KiB`), `t = 2`, `p = 2` → média `400,0 ms`** (desvio `0,0 ms`) |

---

## Arquitetura do Ambiente

```text
                    Cliente / Navegador (Firefox / curl / s_client)
                   [CA Raiz instalada + admin.p12 para /admin (mTLS)]
                                          │
          ┌───────────────────────────────┼───────────────────────────────┐
          │ :80 (HTTP)                    │ :443 (HTTPS / TLS 1.3)        │ :8080 (HTTP CRL)
          ▼                               ▼                               ▼
┌───────────────────────────────────────────────────────────────────────────────────┐
│                    cartorio-norte-nginx (nginx:alpine, volumes :ro)               │
│  • :80   → 301 Moved Permanently para https://$host$request_uri                   │
│  • :8080 → /intermediate.crl (DER, application/pkix-crl, sem HSTS)                │
│  • :443  → TLSv1.3 exclusivo · X25519 · 3 suítes AEAD · HSTS (max-age=31536000)   │
│            mTLS + CRL full-chain (ca-bundle.crl.pem, depth 2) exigido em /admin   │
│            Anti-spoofing: limpa X-Client-Verify e X-Client-Cert-DN fora de /admin │
└─────────────────────────────────────────┬─────────────────────────────────────────┘
                                          │ rede interna Docker (http://app:8000)
                                          ▼
┌───────────────────────────────────────────────────────────────────────────────────┐
│               cartorio-norte-app (FastAPI + Uvicorn, porta não exposta)           │
│  • Login (/register, /login): Argon2id (512 MiB, t=2, p=2, salt 16 B) + SQLite    │
│  • Sessão (/me, /logout): Cookie Secure/HttpOnly/SameSite=Lax + HMAC-SHA-256      │
│    (chave via HMAC_SECRET_KEY + verificação constante hmac.compare_digest)        │
│  • Repouso (/upload, /download/{id}): Envelope Encryption com DEK 256 bits/arquivo│
│    + AES-256-GCM (nonce 12 B único + AAD=file_id) + KEK externa (:ro)             │
│  • /admin: defesa em profundidade exigindo X-Client-Verify=SUCCESS e DN presente  │
└───────────────────────────────────────────────────────────────────────────────────┘

Fora do Git (isolamento de segredos):
  • ../cartorio-norte-root-ca-offline/ca.key.pem  (CA Raiz offline, chmod 400)
  • ../cartorio-norte-secrets/master.key          (KEK 256 bits, montada :ro no app)
  • ca/{intermediate,server,client}/private/      (chaves privadas e admin.p12)
  • servidor/.env                                 (HMAC_SECRET_KEY)
  • app/storage/                                  (SQLite cartorio.db e arquivos .enc)
```

---

## Estrutura do Repositório

```text
.
├── ca/
│   ├── root/
│   │   ├── openssl.cnf                         # Perfil da CA Raiz (8 anos, CA:TRUE, keyCertSign, cRLSign)
│   │   └── public/                             # ca.cert.pem e ca.crl.pem (públicos)
│   └── intermediate/
│       ├── openssl.cnf                         # Perfil da CA Intermediária (pathlen:0, SANs, CDP, 7 dias CRL)
│       └── public/                             # intermediate/server/admin certs, chains e CRLs (PEM/DER)
├── servidor/
│   ├── docker-compose.yml                      # Orquestração integrada Nginx (:ro) + FastAPI (rede interna)
│   ├── nginx.conf                              # TLS 1.3 exclusivo, X25519, 3 suítes, HSTS, CRL :8080, mTLS /admin
│   └── .env.example                            # Modelo de variável HMAC_SECRET_KEY (sem segredos)
├── app/
│   ├── main.py                                 # API FastAPI (Argon2id, Sessão HMAC, Envelope Encryption AES-256-GCM, /admin)
│   ├── benchmark_argon2.py                     # Calibração empírica do Argon2id (24 combinações / 72 execuções)
│   ├── Dockerfile                              # Imagem Python 3.13-slim para o serviço app
│   └── requirements.txt                        # Dependências consolidadas (fastapi, uvicorn, argon2-cffi, cryptography)
├── falhas/
│   ├── falha05_dicionario.py                   # Experimento controlado: ataque de dicionário MD5 vs. SHA-256 vs. Argon2id
│   ├── falha06_nonce_reuso.py                  # Experimento controlado: reuso de nonce no AES-256-GCM (prova XOR)
│   └── falha07_app_vulneravel.py               # Servidor isolado HTTP sem Secure/HttpOnly e sem HMAC (porta 8001)
├── caderno/
│   ├── etapa-01.md ... etapa-08.md             # Caderno cronológico da Parte 1 (hipótese, comandos, evidências, conclusão)
│   ├── integracao-parte-1.md                   # Checkpoint de integração ponta a ponta (baseline v1.0-parte1)
│   ├── falha-01.md ... falha-07.md             # Caderno das 7 falhas controladas (injeção, evidência, correção, reteste)
│   ├── declaracao-uso-ia.md                    # Declaração e análise crítica de uso de IA (Seção 8 do enunciado)
│   └── img/                                    # Capturas reais (DevTools, Firefox e Wireshark)
├── INTEGRACAO.md                               # Contrato Nginx ↔ FastAPI e guia de reprodução local da PKI
├── .gitignore                                  # Bloqueio de chaves, .p12, .env, master.key, estado CA, .db e storage/
├── .dockerignore                               # Exclusão de segredos, artefatos de CA e caderno do contexto Docker
└── README.md
```

> **Higiene de segredos:** nenhuma chave privada (`*.key`, `*key*.pem`, `**/private/`), pacote PKCS#12 (`*.p12`), variável sensível (`.env`), chave mestra (`master.key`), banco local (`*.db`) ou dado cifrado (`app/storage/`) é versionada no Git.

---

## Parte 1 — Construção (Etapas 1 a 8 e Integração)

Todas as etapas da Parte 1 foram concluídas em ordem, validadas contra os critérios do enunciado e consolidadas na tag estável **`v1.0-parte1`**:

| Etapa | Trilha | Resumo do que foi Construído | Principais Evidências / Verificação | Caderno |
| :--- | :---: | :--- | :--- | :---: |
| **1. Ambiente e ficha** | Conjunta | Estrutura do repositório (`ca/`, `servidor/`, `app/`, `caderno/`), `.gitignore` restritivo e formalização dos parâmetros da Ficha 04. | `git check-ignore` validando bloqueio de chaves/segredos; zero chaves no repositório. | [etapa-01.md](caderno/etapa-01.md) |
| **2. CA (Raiz e Intermediária)** | Trilha A | CA Raiz ECDSA P-256 (8 anos, `CA:TRUE`, `keyCertSign`, `cRLSign`, chave cifrada AES-256-CBC isolada offline fora do repo) e CA Intermediária ECDSA P-256 (4 anos, `CA:TRUE, pathlen:0`). | `openssl x509 -text` confirma extensões críticas; `openssl verify` retorna `OK`; chave da Raiz movida para `../cartorio-norte-root-ca-offline/`. | [etapa-02.md](caderno/etapa-02.md) |
| **3. Certificados** | Trilha A | Certificado do servidor (`60 d`, `serverAuth`, SANs `docs.cartorio-norte.lab`, `docs-int.cartorio-norte.lab`, `fd00::20`), cadeia `server.chain.pem` (2 certs, sem Raiz) e certificado de cliente mTLS (`14 d`, `clientAuth`, `admin.p12` com senha). | `openssl verify` retorna `OK` para folha, cadeia e cliente; chaves públicas conferem e SANs batem com a Ficha 04. | [etapa-03.md](caderno/etapa-03.md) |
| **4. CRL** | Trilha A | CRL da Intermediária (PEM e DER, validade **7 dias** + reemissão emergencial sob demanda), publicada via HTTP em `http://docs-int.cartorio-norte.lab:8080/intermediate.crl` e inserida em `CRL Distribution Points`. | Certificado descartável (`serial=1004`) aceito antes, revogado (`keyCompromise`), listado em `openssl crl -text` (local e HTTP) e rejeitado com `error 23`. | [etapa-04.md](caderno/etapa-04.md) |
| **5. Servidor web** | Trilha A | Nginx (`nginx:alpine`) em Docker com todos os mounts `:ro`, TLS 1.3 exclusivo, `X25519`, 3 suítes AEAD, redirect `:80 → :443`, HSTS (`max-age=31536000`), CRL HTTP `:8080` e mTLS + CRL full-chain em `/admin`. | `s_client` aceita TLS 1.3/`X25519` e recusa `-tls1_2` (`alert 70`) e `P-256` (`alert 40`); Firefox com cadeado válido; `testssl.sh` sem desvios da Ficha 04. | [etapa-05.md](caderno/etapa-05.md) |
| **6. Login (Argon2id)** | Trilha B | API FastAPI (`app/main.py`) + SQLite com `argon2-cffi` e benchmark (`app/benchmark_argon2.py`) medindo 24 combinações (72 execuções) no hardware local (`i7-1355U`, `15.63 GiB RAM`). | Configuração escolhida: **`m=512 MiB`, `t=2`, `p=2` → `400,0 ms`** (desvio `0,0 ms`); mesma senha gera hashes PHC com salts de 16 B distintos; `DUMMY_HASH` mitiga enumeração por tempo. | [etapa-06.md](caderno/etapa-06.md) |
| **7. Sessão** | Trilha B | Cookie `session_token` (`Secure`, `HttpOnly`, `SameSite=Lax`, `Max-Age=3600`) com token `base64url({"sub","exp"}).<hmac_sha256>`, chave em `HMAC_SECRET_KEY` e comparação em tempo constante (`hmac.compare_digest`). | Alteração de 1 caractere na assinatura retorna `401 Unauthorized`; atributos comprovados no `Set-Cookie` e no DevTools (inclusive sobre HTTPS TLS 1.3). | [etapa-07.md](caderno/etapa-07.md) |
| **8. Dados em repouso** | Trilha B | *Envelope Encryption* em `/upload` e `/download/{file_id}`: DEK aleatória de 256 bits por arquivo + `AES-256-GCM` (`nonce` 12 B único + `AAD=file_id`), gravando `nonce \|\| ciphertext \|\| tag` em `app/storage/` e cifrando a DEK com KEK externa (`master.key`). | Arquivo em disco ilegível (`+28 B` de nonce+tag); dois uploads iguais geram cifrados diferentes; inversão de 1 bit no disco falha com `409 Conflict` (`InvalidTag`) antes de entregar qualquer byte. | [etapa-08.md](caderno/etapa-08.md) |
| **Integração (`v1.0-parte1`)** | Conjunta | Conexão Nginx ↔ FastAPI via Docker Compose (`app` isolado na rede interna, KEK montada `:ro`), sanitização de `Content-Disposition`, flags no `/logout` e anti-spoofing de cabeçalhos mTLS. | Fluxo completo validado via `curl` e Firefox em `https://docs.cartorio-norte.lab` (`/` → `/register` → `/login` → `/me` → `/upload` → `/download` → `/admin` mTLS → `/logout`). | [integracao-parte-1.md](caderno/integracao-parte-1.md) |

### Endpoints da Aplicação (`app/main.py`)

| Rota | Proteção | Descrição |
| :--- | :--- | :--- |
| `GET /` e `GET /health` | HTTPS (TLS 1.3 + HSTS) | Status operacional e parâmetros ativos (sem expor segredos) |
| `POST /register` e `POST /login` | HTTPS + Argon2id (`512 MiB`, `t=2`, `p=2`) | Cadastro e autenticação com emissão do cookie `session_token` |
| `GET /me` e `POST /logout` | Cookie `session_token` (HMAC-SHA-256) | Consulta de sessão autenticada e encerramento seguro do cookie |
| `POST /upload` e `GET /download/{file_id}` | Cookie `session_token` + controle de posse (`owner`) | Cifragem/decifragem AEAD (`AES-256-GCM`) com DEK por arquivo e KEK externa |
| `GET /admin` | **mTLS + CRL full-chain no Nginx** + checagem `X-Client-Verify` no FastAPI | Área administrativa acessível apenas com certificado de cliente válido e não revogado |

### Política de Atualização da CRL (Justificativa Resumida)

- **Ciclo regular de 7 dias (`default_crl_days = 7`) + reemissão emergencial sob demanda:** acompanha as validades curtas da Ficha 04 (cliente de **14 dias**, servidor de **60 dias**), equilibrando o risco *fail-closed* de expiração da CRL (que bloqueia validações caso a Intermediária fique temporariamente indisponível) com a redução imediata da janela de exposição via `openssl ca -gencrl` + recarga do Nginx em incidentes.
- **Publicação via HTTP puro (`:8080`):** evita dependência circular durante o handshake TLS e conflitos com o HSTS de `docs.cartorio-norte.lab`, mantendo autenticidade e proteção contra *replay* pela assinatura `ecdsa-with-SHA256` e `CRL Number` monotônico (`4096 → 4097 → 4098`). Detalhes completos em [caderno/etapa-04.md](caderno/etapa-04.md).

---

## Parte 2 — Laboratório de Falhas Controladas (Falhas 1 a 7)

Cada falha foi executada isoladamente em branch própria a partir da versão estável (`v1.0-parte1`), seguindo o ciclo **hipótese prévia → injeção controlada → coleta de evidência → correção → reteste**:

| # | Falha Controlada | Trilha | Como foi Injetada | Evidência Real Observada | Correção e Reteste | Caderno / Script |
| :-: | :--- | :---: | :--- | :--- | :--- | :---: |
| **1** | **Certificado expirado ou SAN errado** | A | **1A:** cert vencido (`serial=1006`, `notAfter=09/12/2026 21:00Z`).<br>**1B:** cert válido 60 d com `CN=docs.cartorio-norte.lab`, mas `SAN=DNS:outro-dominio.cartorio-norte.lab` (`serial=1007`). | **1A:** `s_client` (`code 10`), `curl` (`(60) certificate has expired`), Firefox (`Peer’s Certificate has expired.`, sem bypass por HSTS).<br>**1B:** `s_client` sem `-verify_hostname` retornou `0 (ok)` e com `-verify_hostname` falhou (`code 62`); `curl` `(60) no alternative certificate subject name`; Firefox `SSL_ERROR_BAD_CERT_DOMAIN`. | Restaurado `server.chain.pem` oficial; todos os 3 clientes voltaram a validar (`0 (ok)` / `200 OK` / cadeado). | [falha-01.md](caderno/falha-01.md) |
| **2** | **Intermediária sem `pathLen` e `keyUsage`** | A | 2ª intermediária assinada pela Raiz offline com apenas `CA:TRUE` (sem `pathlen:0` e sem `keyUsage`), emitindo cert do servidor. | Divergência real entre 5 clientes: **aceito** por `s_client` padrão, `curl 8.18`, `Node.js v24` e `Firefox` (NSS); **rejeitado** (`error 92: CA cert does not include key usage extension`) por `s_client -x509_strict` e `Python 3.14` (`VERIFY_X509_STRICT`). | 2ª intermediária removida e cadeia oficial restaurada; aceitação unânime nos 5 clientes (inclusive `-x509_strict` e Python 3.14). | [falha-02.md](caderno/falha-02.md) |
| **3** | **Certificado de cliente revogado** | A | Revogação do admin (`serial=1003`, `keyCompromise`), emissão da `CRL 4098` e recarga do Nginx. | Pré-reload: `/admin` continuou **`200 OK` após `+200,5 s`**. Pós-recarga: rejeitado com **`HTTP 400`** (`The SSL certificate error` / `error 23`) no `curl` e Firefox (**`1,460 s`** após recriar Nginx; **`368,048 s`** ponta a ponta, incluindo diagnóstico de cache de tamanho em bind-mount `virtiofs`). | `serial=1003` mantido revogado na `CRL 4098` (RFC 5280) e novo admin emitido (`serial=1008`, 14 d): `1003 → 400`, `1008 → 200 OK`. | [falha-03.md](caderno/falha-03.md) |
| **4** | **Versões antigas de TLS ou suítes fracas** | A | Habilitação temporária de `TLS 1.0`, `1.1` e `1.2` com 4 suítes `CBC` ECDSA (`@SECLEVEL=0`, `prime256v1`) em `nginx.conf`. | `s_client` fechou handshakes em TLS 1.0/1.1/1.2 (`ECDHE-ECDSA-AES128-SHA`); `testssl.sh` acusou protocolos deprecados, **`BEAST` (`VULNERABLE`)** e **`LUCKY13` (`potentially VULNERABLE`)**. | Restaurado `servidor/nginx.conf` de `main`; `testssl.sh` voltou a reportar **TLS 1.3 exclusivo**, `X25519` e zero alertas `BEAST`/`LUCKY13`. | [falha-04.md](caderno/falha-04.md) |
| **5** | **Hashes MD5 ou SHA-256 sem sal** | B | Base sintética com 5 usuários (2 com a mesma senha) em MD5, SHA-256 sem sal e Argon2id (`512 MiB, t=2, p=2`) + ataque de dicionário de 50.000 palavras. | Mesma senha gerou hashes **idênticos** em MD5/SHA-256 e **distintos** no Argon2id. Taxas: **MD5 `374.518,1 tent./s`** (`5/5` em `133,5 ms`), **SHA-256 `415.364,5 tent./s`** (`5/5` em `120,4 ms`, com SHA-NI) vs. **Argon2id `0,3 tent./s`** (**>1,1 milhão de vezes mais lento**). | Auditoria em `app/main.py` confirma uso exclusivo de Argon2id (`Type.ID`, `salt_len=16`) para senhas; zero `md5`. | [falha-05.md](caderno/falha-05.md)<br>[falha05_dicionario.py](falhas/falha05_dicionario.py) |
| **6** | **Nonce reutilizado no AEAD** | B | Nonce fixo (`000000000000000000000000`) cifrando dois documentos sintéticos de 52 bytes (`P1` e `P2`) com a mesma chave AES-256-GCM. | Comprovado bit a bit **`C1 XOR C2 == P1 XOR P2`** (`True`) e **recuperação integral de `P2` sem a chave DEK** via `(C1 XOR C2) XOR P1`. | Reteste com `os.urandom(12)` distinto por operação (`C1 XOR C2 == P1 XOR P2: False`); `app/main.py` gera DEK e nonces novos em todo upload. | [falha-06.md](caderno/falha-06.md)<br>[falha06_nonce_reuso.py](falhas/falha06_nonce_reuso.py) |
| **7** | **Cookie ou token desprotegido** | B | Servidor controlado em HTTP puro (`:8001`), cookie sem `Secure`/`HttpOnly`/`SameSite` e token Base64URL sem assinatura HMAC. | Wireshark (`http && tcp.port == 8001`, `Pacote 8178`) capturou `Cookie: session_token=...` **em texto claro**; payload forjado com `"sub":"admin"` foi **aceito (`200 OK`)** sem HMAC. | Reteste em `app/main.py` rejeita o token forjado com **`401 Unauthorized`** (`hmac.compare_digest`) e restaura `HttpOnly`, `Secure`, `SameSite=lax` e HMAC-SHA-256. | [falha-07.md](caderno/falha-07.md)<br>[falha07_app_vulneravel.py](falhas/falha07_app_vulneravel.py) |

---

## Como Reproduzir e Verificar o Ambiente

> **Nota sobre chaves privadas:** como segredos nunca são versionados no Git, para subir o Nginx localmente é necessário possuir a chave do servidor (`ca/server/private/server.key.pem`) e, para `/admin`, a chave/pacote do cliente (`ca/client/private/admin.key.pem` e `admin.p12`) — seja espelhando a PKI da equipe em laboratório ou regenerando uma PKI local de treino conforme documentado em [INTEGRACAO.md](INTEGRACAO.md).

### 1. Configurar `/etc/hosts` e segredos locais fora do Git

```bash
# 1. Resolução local dos domínios da Ficha 04
echo "127.0.0.1 docs.cartorio-norte.lab docs-int.cartorio-norte.lab" | sudo tee -a /etc/hosts

# 2. Criar chave mestra (KEK 256 bits) fora do repositório e chave HMAC em servidor/.env
mkdir -p ../cartorio-norte-secrets app/storage && chmod 700 ../cartorio-norte-secrets
python3 -c "import secrets; open('../cartorio-norte-secrets/master.key', 'w').write(secrets.token_hex(32))"
chmod 400 ../cartorio-norte-secrets/master.key
python3 -c "import secrets; open('servidor/.env', 'w').write('HMAC_SECRET_KEY=' + secrets.token_hex(32) + '\n')"
chmod 600 servidor/.env
```

### 2. Subir a stack integrada (Nginx + FastAPI)

```bash
docker compose -f servidor/docker-compose.yml up -d --build
```

> **Observação sobre validade da CRL:** a CRL versionada (`CRL Number: 4098`) tem `Next Update` em **`17/12/2026`** e o certificado de cliente atual (`serial=1008`) vence em **`24/12/2026`**. Caso a demonstração/arguição ocorra após essas datas, basta regenerar a CRL com `openssl ca -config ca/intermediate/openssl.cnf -gencrl` (atualizando `intermediate.crl` e `ca-bundle.crl.pem`) ou reemitir `admin.cert.pem` com `-days 14`.

### 3. Comandos rápidos de verificação

```bash
# TLS 1.3 + X25519 aceito; TLS 1.2 e curva P-256 recusados
openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab -CAfile ca/root/public/ca.cert.pem -verify_hostname docs.cartorio-norte.lab -tls1_3 -groups X25519 </dev/null
openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab -tls1_2 </dev/null
openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab -tls1_3 -groups P-256 </dev/null

# Auditoria automatizada com testssl.sh (Docker)
NGINX_IP=$(docker inspect -f '{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' cartorio-norte-nginx)
docker run --rm --network servidor_default \
  --add-host "docs.cartorio-norte.lab:${NGINX_IP}" \
  -v "$PWD/ca/root/public/ca.cert.pem:/ca.pem:ro" \
  drwetter/testssl.sh:3.2 --color 0 --quiet --add-ca /ca.pem \
  --protocols --cipher-per-proto --server-defaults --headers \
  https://docs.cartorio-norte.lab:443

# HSTS, CRL HTTP (:8080) e mTLS em /admin
curl -sSI --cacert ca/root/public/ca.cert.pem https://docs.cartorio-norte.lab/health
curl -sSf http://docs-int.cartorio-norte.lab:8080/intermediate.crl | openssl crl -inform DER -noout -text
curl -sS -i --cacert ca/root/public/ca.cert.pem https://docs.cartorio-norte.lab/admin
curl -sS -i --cacert ca/root/public/ca.cert.pem --cert ca/intermediate/public/admin.cert.pem --key ca/client/private/admin.key.pem https://docs.cartorio-norte.lab/admin

# Benchmark Argon2id e scripts das Falhas 5 e 6 (em virtualenv com app/requirements.txt)
python3 app/benchmark_argon2.py
python3 falhas/falha05_dicionario.py
python3 falhas/falha06_nonce_reuso.py
```

No **Firefox**: importe `ca/root/public/ca.cert.pem` em *Autoridades* (sem desativar verificações) e `ca/client/private/admin.p12` em *Seus certificados* para validar o cadeado em `https://docs.cartorio-norte.lab/docs` e o acesso mTLS em `https://docs.cartorio-norte.lab/admin`.

---

## Divisão de Responsabilidades, Regras e Uso de IA

| Fase | Trilha A — Mateus de Souza Arruda | Trilha B — Lorena Strobel Campos | Trabalho Conjunto |
| :--- | :--- | :--- | :--- |
| **Setup** | — | — | **Etapa 1:** Repositório, `.gitignore`, `README.md` e formalização da Ficha 04. |
| **Parte 1** | **Etapas 2, 3, 4 e 5:** PKI (Raiz offline + Intermediária `pathlen:0`), Certificados ECDSA P-256 (SANs + IPv6 + PKCS#12), CRL HTTP, Docker + Nginx (TLS 1.3, `X25519`, HSTS, mTLS + CRL, `testssl.sh`). | **Etapas 6, 7 e 8:** FastAPI (`app/main.py`), benchmark Argon2id (`~400 ms`), cookies seguros + HMAC-SHA-256 (`compare_digest`), Envelope Encryption (`AES-256-GCM` + KEK externa) e `app/Dockerfile`. | **Checkpoint de Integração (`v1.0-parte1`):** Integração Nginx ↔ FastAPI, revisão cruzada de hardening e testes ponta a ponta. |
| **Parte 2** | **Falhas 1, 2, 3 e 4:** Expirado/SAN errado, Intermediária sem restrições (5 clientes), Revogação mTLS + latência, Downgrade TLS 1.0–1.2/CBC + `testssl.sh`. | **Falhas 5, 6 e 7:** Dicionário MD5/SHA-256 vs. Argon2id, Reuso de nonce AEAD (prova XOR), Cookie/token desprotegido no Wireshark + forja sem HMAC. | **Revisão cruzada e Arguição Oral:** Auditoria do `caderno/`, conferência de ausência de segredos e execução cruzada de todas as etapas/falhas para a arguição ao vivo. |

### Conformidade com as Regras do Enunciado

- **Bibliotecas consolidadas:** apenas `OpenSSL`, `argon2-cffi` e `cryptography` (`AESGCM`) — nenhum algoritmo criptográfico próprio.
- **TLS 1.3 exclusivo:** mantido em todo o projeto (relaxado somente de forma controlada e temporária durante a Falha 4).
- **Isolamento e dados sintéticos:** falhas executadas exclusivamente no ambiente da equipe, com usuários e documentos 100% sintéticos e zero segredos no Git.
- **Declaração e análise crítica de uso de IA (Seção 8):** registrada com os principais prompts e análise crítica de limitações/erros em [caderno/declaracao-uso-ia.md](caderno/declaracao-uso-ia.md) *(todas as evidências foram coletadas diretamente nas máquinas da equipe)*.

---

## Referências

- **Ristić, I.** *Bulletproof TLS and PKI*. Feisty Duck.
- **Aumasson, J.-P.** *Serious Cryptography*. No Starch Press.
- **RFC 5280** — Internet X.509 Public Key Infrastructure Certificate and CRL Profile.
- **RFC 6125** — Representation and Verification of Domain-Based Application Service Identity.
- **RFC 7748** — Elliptic Curves for Security (`X25519`).
- **RFC 8446** — The Transport Layer Security (TLS) Protocol Version 1.3.
- **RFC 9106** — Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications.
- **Mozilla Server Side TLS** & **NIST SP 800-52 Rev. 2** — Guidelines for the Selection, Configuration, and Use of TLS Implementations.
