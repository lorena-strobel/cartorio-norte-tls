# Caderno de Laboratório - Etapa 07: Sessão Segura (Cookies e HMAC-SHA-256)

## 1. Identificação

- **Etapa:** 07 — Sessão (Cookies `Secure`, `HttpOnly`, `SameSite` + Token HMAC-SHA-256)
- **Data:** 08/12/2026
- **Horário:** 21:45–22:05
- **Autora:** Lorena Strobel Campos (Pessoa B — Trilha B)
- **Disciplina:** Segurança de Sistemas de Computação (IFMT)
- **Professor:** Ruy de Oliveira
- **Ficha Designada:** **Ficha 04** (`docs.cartorio-norte.lab`)

---

## 2. Hipótese (escrita antes da execução)

Ao emitir no endpoint `POST /login` um cookie de sessão configurado com os atributos `Secure`, `HttpOnly`, `SameSite=Lax` e expiração (`Max-Age=3600`), carregando um token com usuário (`sub`) e expiração (`exp`) assinado via **HMAC-SHA-256** com chave mantida exclusivamente na variável de ambiente `HMAC_SECRET_KEY` e validado em tempo constante com `hmac.compare_digest`:

1. O cabeçalho `Set-Cookie` retornado no login exibirá todas as diretivas de proteção (`HttpOnly`, `Secure`, `SameSite=lax` e `Max-Age`), e os atributos do cookie poderão ser inspecionados no navegador (com validação definitiva de `Secure` sobre TLS 1.3 no Checkpoint de Integração atrás do Nginx HTTPS).
2. Requisições para a rota protegida `GET /me` enviando o cookie legítimo serão aceitas (`200 OK`) retornando o usuário autenticado.
3. Qualquer adulteração no payload ou na assinatura do token (mesmo de 1 único caractere) será detectada pela verificação em tempo constante (`hmac.compare_digest`) e rejeitada com `401 Unauthorized`, sem expor a chave `HMAC_SECRET_KEY` no código ou no Git.

---

## 3. Item 1 — Emissão de Cookie Seguro e Assinatura HMAC-SHA-256

A aplicação em `app/main.py` foi atualizada seguindo o contrato do `INTEGRACAO.md` (porta `8000`, rota raiz `GET /`, cabeçalho `X-Client-Cert-DN` em `GET /admin`, variável de ambiente `HMAC_SECRET_KEY`):

- **Token:** `<base64url({"sub": username, "exp": timestamp})>.<hmac_sha256_hex>`
- **Chave secreta:** gerada dinamicamente em variável de ambiente (`HMAC_SECRET_KEY`, mínimo 32 caracteres), nunca versionada no código ou Git.
- **Verificação:** assinatura comparada exclusivamente via `hmac.compare_digest(assinatura_recebida, assinatura_esperada)` (tempo constante) seguida de checagem da expiração `exp`.
- **Cookie `session_token`:** `HttpOnly`, `Secure` (padrão `true`), `SameSite=lax`, `Max-Age=3600`, `Path=/`.

### 3.1. Comandos Executados

Aba 1 (chave HMAC em variável de ambiente + servidor FastAPI na porta `8000`):
```bash
git checkout -b etapa-07
source .venv/Scripts/activate
export HMAC_SECRET_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Aba 2 (login exibindo o cabeçalho `Set-Cookie` — senha sintética mascarada):
```bash
curl -i -s -X POST http://127.0.0.1:8000/login \
  -H "Content-Type: application/json" \
  -d '{"username":"escrevente1","password":"[REDACTED]"}'
```

### 3.2. Evidência

```text
HTTP/1.1 200 OK
date: Wed, 09 Dec 2026 01:54:45 GMT
server: uvicorn
content-length: 139
content-type: application/json
set-cookie: session_token=eyJzdWIiOiJlc2NyZXZlbnRlMSIsImV4cCI6MTc5Njc4NDg4NX0.09ecf80c9fea50df60cdcb82f10f56172c5b921cffbdcecfd8777531a9f0a569; HttpOnly; Max-Age=3600; Path=/; SameSite=lax; Secure

{"mensagem":"Login realizado com sucesso.","username":"escrevente1","tempo_login_ms":475.52,"sessao_expira_em":"2026-12-09T02:54:45+00:00"}
```

*(Observação: o cabeçalho `set-cookie` contém integralmente `HttpOnly`, `Max-Age=3600`, `Path=/`, `SameSite=lax` e `Secure`. O payload `eyJzdWIiOiJlc2NyZXZlbnRlMSIsImV4cCI6MTc5Njc4NDg4NX0` decodifica para `{"sub":"escrevente1","exp":1796784885}` — usuário e expiração.)*

---

## 4. Item 2 — Validação em Tempo Constante (`hmac.compare_digest`) e Rejeição de Token Adulterado

### 4.1. Comandos Executados

```bash
# 1. Acesso autenticado a /me com o token legítimo (terminado em ...569)
curl -i -s http://127.0.0.1:8000/me \
  -H "Cookie: session_token=eyJzdWIiOiJlc2NyZXZlbnRlMSIsImV4cCI6MTc5Njc4NDg4NX0.09ecf80c9fea50df60cdcb82f10f56172c5b921cffbdcecfd8777531a9f0a569"

# 2. Tentativa com 1 único caractere adulterado na assinatura (...569 -> ...560)
curl -i -s http://127.0.0.1:8000/me \
  -H "Cookie: session_token=eyJzdWIiOiJlc2NyZXZlbnRlMSIsImV4cCI6MTc5Njc4NDg4NX0.09ecf80c9fea50df60cdcb82f10f56172c5b921cffbdcecfd8777531a9f0a560"

# 3. Tentativa sem cookie de sessão
curl -i -s http://127.0.0.1:8000/me
```

### 4.2. Evidência

Token legítimo (`200 OK`):
```text
HTTP/1.1 200 OK
date: Wed, 09 Dec 2026 02:04:22 GMT
server: uvicorn
content-length: 92
content-type: application/json

{"autenticado":true,"username":"escrevente1","sessao_expira_em":"2026-12-09T02:54:45+00:00"}
```

Token adulterado em 1 caractere (`401 Unauthorized`):
```text
HTTP/1.1 401 Unauthorized
date: Wed, 09 Dec 2026 02:04:27 GMT
server: uvicorn
content-length: 54
content-type: application/json

{"detail":"Token de sessão inválido ou adulterado."}
```

Requisição sem cookie (`401 Unauthorized`):
```text
{"detail":"Sessão ausente. Faça login primeiro."}
```

---

## 5. Item 3 — Inspeção dos Atributos do Cookie no Navegador e Auditoria do Git

No navegador (`http://localhost:8000/docs`, tratado como *potentially trustworthy origin*), após executar `POST /login` com as credenciais sintéticas, a aba **DevTools → Application → Cookies** exibiu o cookie `session_token` com todos os atributos de segurança ativos (`HttpOnly ✓`, `Secure ✓`, `SameSite: Lax` e expiração `2026-12-09...`):

![Atributos do cookie session_token no DevTools](img/etapa-07-cookie-devtools.png)

#### Validação Definitiva do Cookie `Secure` sobre HTTPS TLS 1.3 (Checkpoint de Integração — 09/12/2026)

Após integrar o FastAPI atrás do proxy reverso Nginx em Docker (`https://docs.cartorio-norte.lab`, TLS 1.3 + `X25519` + HSTS), o `POST /login` foi executado novamente tanto via `curl` quanto no **Firefox** (`https://docs.cartorio-norte.lab/docs`):
- Cabeçalho `Set-Cookie` recebido sobre TLS 1.3: `session_token=<token>; HttpOnly; Max-Age=3600; Path=/; SameSite=lax; Secure` acompanhado de `Strict-Transport-Security: max-age=31536000`.
- **Firefox DevTools → Armazenamento → Cookies (`https://docs.cartorio-norte.lab`):** confirmado `session_token` com `HttpOnly: true`, `Secure: true`, `SameSite: "Lax"` e expiração `+1 hora` (atualizado em `Thu, 10 Dec 2026 00:36:17 GMT`).
- Registro completo do fluxo integrado disponível em [caderno/integracao-parte-1.md](integracao-parte-1.md).

### 5.1. Auditoria do Git (`git status -s`)

```text
 M app/main.py
?? caderno/etapa-07.md
?? caderno/img/
```

A chave `HMAC_SECRET_KEY` permaneceu exclusivamente em variável de ambiente na memória do processo, sem qualquer exposição no código-fonte ou no repositório Git.

---

## 6. Conclusão Técnica

A hipótese inicial foi integralmente confirmada:

1. **Proteção do Cookie de Sessão:** O cookie `session_token` emitido no login aplica todas as bandeiras exigidas (`Secure`, `HttpOnly`, `SameSite=Lax` e expiração `Max-Age=3600`), mitigando interceptação em texto claro, leitura via JavaScript (XSS) e envio indevido *cross-site* (CSRF), com comprovação tanto no cabeçalho HTTP `Set-Cookie` quanto no DevTools do navegador.
2. **Integridade com HMAC-SHA-256 e Tempo Constante:** O token carrega usuário (`sub`) e expiração (`exp`) autenticados por HMAC-SHA-256 com chave em variável de ambiente (`HMAC_SECRET_KEY`). A alteração de um único caractere na assinatura (`...569` → `...560`) foi imediatamente detectada pela comparação em tempo constante (`hmac.compare_digest`) e rejeitada com `HTTP 401 Unauthorized`.
3. **Alinhamento ao Contrato de Integração:** A aplicação passou a adotar integralmente as convenções do `INTEGRACAO.md` (porta `8000`, rota `GET /`, variável `HMAC_SECRET_KEY` e cabeçalho `X-Client-Cert-DN` em `GET /admin`), mantendo o repositório livre de segredos.
4. **Critério de Verificação da Etapa 7:** Atendido integralmente (*"Um token alterado é rejeitado; os atributos do cookie aparecem no navegador"*), habilitando o avanço para a **Etapa 8 (Dados em repouso: envelope encryption com DEK de 256 bits + AES-256-GCM + KEK externa)**.
