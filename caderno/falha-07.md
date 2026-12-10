# Caderno de Laboratório - Falha 07: Cookie ou Token Desprotegido

## 1. Identificação

- **Falha:** 07 — Cookie ou token desprotegido (HTTP sem `Secure`/`HttpOnly` e token sem HMAC)
- **Data:** 09/12/2026
- **Horário:** 23:05–23:25
- **Autora:** Lorena Strobel Campos (Pessoa B — Trilha B)
- **Disciplina:** Segurança de Sistemas de Computação (IFMT)
- **Professor:** Ruy de Oliveira
- **Ficha Designada:** **Ficha 04** (`docs.cartorio-norte.lab`)
- **Base estável de partida:** Tag `v1.0-parte1` (`main` pós-merge das falhas anteriores)

---

## 2. Hipótese (escrita antes da execução)

Ao remover as proteções de sessão em um servidor controlado de teste (`falhas/falha07_app_vulneravel.py`) — servindo em **HTTP puro**, emitindo o cookie `session_token` **sem `Secure`, sem `HttpOnly` e sem `SameSite`**, e gerando/validando o token **sem assinatura HMAC-SHA-256** (apenas Base64URL):

1. **Interceptação em texto claro no Wireshark:** ao capturar o tráfego na interface de *loopback* filtrando por `http && tcp.port == 8001`, o cabeçalho `Cookie: session_token=...` aparecerá integralmente legível em texto claro na rede, e o `Set-Cookie` será emitido sem `Secure` e sem `HttpOnly`.
2. **Forja de identidade sem HMAC:** alterando o payload Base64URL do token para trocar `"sub":"escrevente1"` por `"sub":"admin"`, o servidor vulnerável **aceitará o token forjado (`200 OK`)** e autenticará o invasor como `admin`.
3. **Correção e Reteste com a aplicação oficial (`app/main.py`):** ao restaurar a aplicação segura (com `HMAC_SECRET_KEY`, `hmac.compare_digest` e cookie com `Secure`, `HttpOnly`, `SameSite=lax`), o token forjado sem HMAC será imediatamente **rejeitado com `401 Unauthorized`**, e o cabeçalho `Set-Cookie` voltará a exibir todas as bandeiras de segurança e assinatura HMAC-SHA-256.

---

## 3. Injeção da Falha e Execução (HTTP sem `Secure`/`HttpOnly` e Token sem HMAC)

Na branch isolada `falha-7`, foi criado o servidor controlado `falhas/falha07_app_vulneravel.py` rodando em **HTTP puro na porta `8001`**, emitindo `session_token` com `secure=False`, `httponly=False`, `samesite=None` e sem assinatura HMAC (apenas `base64url({"sub": username, "exp": exp})`), e aceitando qualquer payload Base64URL em `GET /me` sem checagem de integridade.

### 3.1. Comandos Executados

Aba 1 (servidor vulnerável em HTTP):
```bash
git checkout -b falha-7
source .venv/Scripts/activate
uvicorn falhas.falha07_app_vulneravel:app --host 127.0.0.1 --port 8001
```

Aba 2 (com Wireshark capturando `\Device\NPF_Loopback` com filtro `http && tcp.port == 8001` — senha mascarada):
```bash
# 1. Login vulnerável (sem Secure, sem HttpOnly, sem SameSite, sem HMAC)
curl -i -s -X POST http://127.0.0.1:8001/login \
  -H "Content-Type: application/json" \
  -d '{"username":"escrevente1","password":"[REDACTED]"}'

# 2. Forja de token trocando "escrevente1" por "admin" (sem HMAC) e envio para /me
TOKEN_FORJADO=$(python -c "import base64, json, time; p=json.dumps({'sub':'admin','exp':int(time.time())+3600}, separators=(',',':')).encode(); print(base64.urlsafe_b64encode(p).decode().rstrip('='))")
curl -i -s http://127.0.0.1:8001/me -H "Cookie: session_token=$TOKEN_FORJADO"
```

---

## 4. Evidências da Falha Injetada

### 4.1. Resposta de Login Vulnerável (`Set-Cookie` sem `Secure`/`HttpOnly`/`SameSite` e sem HMAC)

```text
HTTP/1.1 200 OK
date: Thu, 10 Dec 2026 03:16:35 GMT
server: uvicorn
content-length: 215
content-type: application/json
set-cookie: session_token=eyJzdWIiOiJlc2NyZXZlbnRlMSIsImV4cCI6MTc5Njg3NjE5Nn0; Max-Age=3600; Path=/

{"mensagem":"Login (VULNERÁVEL - sem HMAC, sem Secure, sem HttpOnly).","username":"escrevente1","token_sem_hmac":"eyJzdWIiOiJlc2NyZXZlbnRlMSIsImV4cCI6MTc5Njg3NjE5Nn0","sessao_expira_em":"2026-12-10T04:16:36+00:00"}
```

### 4.2. Token Forjado como `admin` ACEITO sem HMAC (`200 OK`)

```text
date: Thu, 10 Dec 2026 03:16:43 GMT
server: uvicorn
content-length: 115
content-type: application/json

{"autenticado":true,"modo":"VULNERAVEL_SEM_HMAC","username":"admin","sessao_expira_em":"2026-12-10T04:16:43+00:00"}
```

*(O payload forjado `eyJzdWIiOiJhZG1pbiIsImV4cCI6MTc5Njg3NjIwM30` decodifica para `{"sub":"admin","exp":1796876203}` — escalação trivial de privilégio sem conhecer nenhuma chave!)*

### 4.3. Captura do Cookie em Texto Claro no Wireshark (`Pacote 8178`)

No Wireshark (`Adapter for loopback traffic capture`, filtro `http && tcp.port == 8001`), o pacote `GET /me HTTP/1.1` (`127.0.0.1:53766 -> 127.0.0.1:8001`) expôs integralmente o cabeçalho `Cookie: session_token=eyJzdWIiOiJhZG1pbiIsImV4cCI6MTc5Njg3NjIwM30` em texto claro:

![Cookie de sessão visível em texto claro no Wireshark (HTTP)](img/falha-07-wireshark-cookie-http.jpg)

---

## 5. Correção e Reteste (Aplicação Oficial com HMAC-SHA-256 + Flags Seguras)

O servidor vulnerável da porta `8001` foi encerrado e a aplicação oficial `app/main.py` foi executada na porta `8000` com `HMAC_SECRET_KEY` em variável de ambiente, validação em tempo constante (`hmac.compare_digest`) e cookie `session_token` emitido com `HttpOnly`, `Secure`, `SameSite=lax` e `Max-Age=3600` (e servido exclusivamente sob HTTPS TLS 1.3 + HSTS atrás do Nginx na stack integrada `v1.0-parte1`).

### 5.1. Comandos de Correção e Reteste

Aba 1 (servidor oficial seguro `app/main.py` na porta `8000`):
```bash
export HMAC_SECRET_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Aba 2 (reteste com o mesmo `TOKEN_FORJADO`, novo login seguro e auditoria Git):
```bash
# 1. Mesmo token forjado enviado à app com HMAC -> esperado: 401 Unauthorized
curl -i -s http://127.0.0.1:8000/me -H "Cookie: session_token=$TOKEN_FORJADO"

# 2. Novo login na app segura confirmando HMAC + HttpOnly + Secure + SameSite=lax
curl -i -s -X POST http://127.0.0.1:8000/login \
  -H "Content-Type: application/json" \
  -d '{"username":"escrevente1","password":"[REDACTED]"}'

git status -s
```

### 5.2. Evidência do Reteste

Token forjado REJEITADO com HMAC ativo (`401 Unauthorized`):
```text
HTTP/1.1 401 Unauthorized
date: Thu, 10 Dec 2026 03:20:54 GMT
server: uvicorn
content-length: 41
content-type: application/json

{"detail":"Token de sessão malformado."}
```

Novo login seguro confirmando assinatura HMAC-SHA-256 e todas as bandeiras do cookie (`200 OK`):
```text
HTTP/1.1 200 OK
date: Thu, 10 Dec 2026 03:20:58 GMT
server: uvicorn
content-length: 139
content-type: application/json
set-cookie: session_token=eyJzdWIiOiJlc2NyZXZlbnRlMSIsImV4cCI6MTc5Njg3NjQ1OX0.1b2284cc2546a34496fd7a026ab19ee21305d82b0131c62655ab996691ebbfd5; HttpOnly; Max-Age=3600; Path=/; SameSite=lax; Secure

{"mensagem":"Login realizado com sucesso.","username":"escrevente1","tempo_login_ms":449.95,"sessao_expira_em":"2026-12-10T04:20:59+00:00"}
```

Auditoria do Git (`git status -s`):
```text
?? caderno/falha-07.md
?? caderno/img/falha-07-wireshark-cookie-http.jpg
?? falhas/falha07_app_vulneravel.py
```

*(Conforme já validado adicionalmente na Etapa 7 e na Integração `v1.0-parte1`, mesmo um token no formato `<payload>.<assinatura>` que tenha 1 único caractere adulterado é igualmente rejeitado com `401 Unauthorized` via `hmac.compare_digest`, e sob o Nginx TLS 1.3 o tráfego HTTPS impede leitura do cookie em texto claro no Wireshark.)*

---

## 6. Conclusão Técnica

A hipótese foi **integralmente confirmada**:

1. **Exposição de Cookie em HTTP no Wireshark:** Sem `Secure`, sem `HttpOnly` e sobre HTTP puro, o cabeçalho `Set-Cookie` omitiu todas as diretivas de proteção e o Wireshark (`Pacote 8178`) capturou o cookie `session_token` completamente legível em texto claro na rede.
2. **Forja de Identidade sem HMAC vs. Bloqueio com HMAC:** Sem validação HMAC, o payload Base64URL forjado com `"sub":"admin"` foi aceito com `200 OK` (`"username":"admin"`). No reteste contra `app/main.py` (com `HMAC-SHA-256` via `HMAC_SECRET_KEY` e `hmac.compare_digest`), o mesmo token forjado foi imediatamente rejeitado com `HTTP 401 Unauthorized`, e o login restaurou `HttpOnly`, `Secure`, `SameSite=lax` e `Max-Age=3600`.
3. **Critério de Verificação da Falha 7:** Atendido integralmente (*"Cookie visível no Wireshark; token alterado aceito sem HMAC e rejeitado com HMAC"*), encerrando **todas as etapas e falhas da Trilha B (Etapas 6–8 e Falhas 5–7)**!
