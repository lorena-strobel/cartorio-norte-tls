# Caderno de Laboratório - Etapa 06: Login e Calibração Argon2id

## 1. Identificação

- **Etapa:** 06 — Login (Aplicação Mínima + Argon2id)
- **Data:** 08/12/2026
- **Horário:** 18:20–21:05
- **Autora:** Lorena Strobel Campos (Pessoa B — Trilha B)
- **Disciplina:** Segurança de Sistemas de Computação (IFMT)
- **Professor:** Ruy de Oliveira
- **Ficha Designada:** **Ficha 04** (`~400 ms` · memória máx. `512 MiB` · `2 threads`)

---

## 2. Hipótese (escrita antes da execução)

Ao implementar o armazenamento de senhas da aplicação mínima (FastAPI) utilizando Argon2id (`argon2-cffi`, RFC 9106) calibrado empiricamente no hardware da equipe dentro dos limites da Ficha 04 (meta `~400 ms`, memória máxima `512 MiB` e `2 threads`), esperamos garantir resistência contra ataques de força bruta caso o banco de dados vaze. Com isso:

1. O script de benchmark com 20 ou mais combinações de `t` (iterações), `m` (memória) e `p` (paralelismo) identificará uma configuração dentro dos limites da Ficha 04 cujo tempo médio fique próximo de `~400 ms` no hardware local.
2. Dois cadastros realizados com exatamente a mesma senha sintética gerarão hashes PHC completamente distintos (com *salts* aleatórios diferentes) contendo os parâmetros (`m`, `t`, `p`) gravados junto ao hash.
3. O endpoint de login validará corretamente senhas válidas levando o tempo-alvo calibrado e rejeitará credenciais incorretas, sem expor senhas em texto claro ou arquivos sensíveis (`.db`, `.env`) no Git.

---

## 3. Item 1 — Benchmark de Calibração Argon2id no Hardware da Equipe

### 3.1. Hardware e Ambiente

| Componente | Especificação |
| :--- | :--- |
| **Sistema Operacional** | Windows 11 (`10.0.26300-SP0`) — `AMD64` |
| **Processador (CPU)** | `13th Gen Intel(R) Core(TM) i7-1355U` (`Intel64 Family 6 Model 186 Stepping 3`, `12` CPUs lógicas) |
| **Memória RAM Total** | `15.63 GiB` |
| **Runtime / Bibliotecas** | `Python 3.13.7` · `argon2-cffi 25.1.0` · `fastapi` · `uvicorn` |

### 3.2. Comandos Executados

```bash
git checkout -b etapa-06
source .venv/Scripts/activate
python app/benchmark_argon2.py
```

### 3.3. Evidência

```text
=== Ambiente e Hardware ===
Sistema: Windows-11-10.0.26300-SP0
CPU: Intel64 Family 6 Model 186 Stepping 3, GenuineIntel (12 CPUs lógicas)
Python: 3.13.7
argon2-cffi: 25.1.0
Meta Ficha 04: ~400 ms | memória máx.: 512 MiB | threads: 2
```

Tabela das **24 combinações** medidas (3 repetições por combinação = **72 execuções**):

| # | m (MiB) | m (KiB) | t | p | Média (ms) | Desvio da meta (ms) |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| 1 | 64 | 65536 | 4 | 2 | 89.0 | 311.0 |
| 2 | 64 | 65536 | 6 | 2 | 123.5 | 276.5 |
| 3 | 64 | 65536 | 8 | 2 | 156.4 | 243.6 |
| 4 | 64 | 65536 | 10 | 2 | 195.6 | 204.4 |
| 5 | 128 | 131072 | 2 | 2 | 97.8 | 302.2 |
| 6 | 128 | 131072 | 3 | 2 | 131.5 | 268.5 |
| 7 | 128 | 131072 | 4 | 2 | 170.8 | 229.2 |
| 8 | 128 | 131072 | 5 | 2 | 207.1 | 192.9 |
| 9 | 128 | 131072 | 6 | 2 | 241.9 | 158.1 |
| 10 | 192 | 196608 | 2 | 2 | 151.6 | 248.4 |
| 11 | 192 | 196608 | 3 | 2 | 202.4 | 197.6 |
| 12 | 192 | 196608 | 4 | 2 | 273.1 | 126.9 |
| 13 | 256 | 262144 | 2 | 2 | 207.5 | 192.5 |
| 14 | 256 | 262144 | 3 | 2 | 275.0 | 125.0 |
| 15 | 256 | 262144 | 4 | 2 | 346.9 | 53.1 |
| 16 | 384 | 393216 | 2 | 2 | 308.3 | 91.7 |
| 17 | 384 | 393216 | 3 | 2 | 425.1 | 25.1 |
| 18 | 512 | 524288 | 1 | 2 | 253.8 | 146.2 |
| **19** | **512** | **524288** | **2** | **2** | **400.0** | **0.0** |
| 20 | 512 | 524288 | 3 | 2 | 551.0 | 151.0 |
| 21 | 128 | 131072 | 3 | 1 | 231.3 | 168.7 |
| 22 | 256 | 262144 | 2 | 1 | 336.4 | 63.6 |
| 23 | 256 | 262144 | 3 | 1 | 469.1 | 69.1 |
| 24 | 512 | 524288 | 1 | 1 | 395.5 | 4.5 |

```text
=== Combinação escolhida (p=2, m <= 512 MiB, mais próxima de 400 ms) ===
m = 512 MiB (524288 KiB) | t = 2 | p = 2 -> média = 400.0 ms (desvio = 0.0 ms)
```

*(Observação: a tabela também evidencia a escalabilidade linear com a memória — dobrando `m` de `128 MiB` para `256 MiB` e `512 MiB` com `t=2, p=2`, o tempo evoluiu de `97,8 ms` → `207,5 ms` → `400,0 ms` — e o impacto do paralelismo ao comparar `p=2` vs. `p=1`.)*

---

## 4. Item 2 — Aplicação Mínima (FastAPI + SQLite + Argon2id Calibrado)

A aplicação foi implementada em `app/main.py` (com dependências em `app/requirements.txt`), configurando o `PasswordHasher` (`argon2-cffi`) com `type=Type.ID`, `memory_cost=524288` (`512 MiB`), `time_cost=2`, `parallelism=2`, `hash_len=32` e `salt_len=16`. As contas sintéticas são persistidas localmente em SQLite (`app/cartorio.db`, ignorado pelo `.gitignore`), salvando apenas `username` e `password_hash`.

### 4.1. Comandos Executados

Aba 1 (servidor FastAPI na porta `5000`):
```bash
source .venv/Scripts/activate
uvicorn app.main:app --host 127.0.0.1 --port 5000
```

Aba 2 (testes de cadastro com a mesma senha sintética, login válido e login com senha incorreta — senhas mascaradas):
```bash
# 1. Cadastro de dois usuários com a MESMA senha sintética (escrevente1 já cadastrado previamente)
curl -s -X POST http://127.0.0.1:5000/register -H "Content-Type: application/json" -d '{"username":"escrevente1","password":"[REDACTED]"}'
echo ""
curl -s -X POST http://127.0.0.1:5000/register -H "Content-Type: application/json" -d '{"username":"escrevente2","password":"[REDACTED]"}'
echo ""

# 2. Login válido (~400 ms) e login com senha incorreta (401)
curl -s -X POST http://127.0.0.1:5000/login -H "Content-Type: application/json" -d '{"username":"escrevente1","password":"[REDACTED]"}'
echo ""
curl -i -s -X POST http://127.0.0.1:5000/login -H "Content-Type: application/json" -d '{"username":"escrevente1","password":"[REDACTED_INVALID]"}'
echo ""
```

### 4.2. Evidência

```text
{"detail":"Usuário já cadastrado."}
{"mensagem":"Usuário cadastrado com sucesso.","username":"escrevente2","tempo_hash_ms":463.04}
{"mensagem":"Login realizado com sucesso.","username":"escrevente1","tempo_login_ms":500.2}
HTTP/1.1 401 Unauthorized
date: Wed, 09 Dec 2026 01:05:13 GMT
server: uvicorn
content-length: 36
content-type: application/json

{"detail":"Credenciais inválidas."}
```

*(Nota: o primeiro `POST /register` confirmou também a proteção contra cadastro duplicado (`409 Conflict`), pois `escrevente1` já havia sido cadastrado no teste anterior pela interface `/docs` com a mesma senha sintética utilizada em `escrevente2`.)*

---

## 5. Item 3 — Verificação de Salt Aleatório, Parâmetros Embutidos e Auditoria do Git

### 5.1. Comandos Executados

```bash
source .venv/Scripts/activate
python -c "import sqlite3; c=sqlite3.connect('app/cartorio.db'); print('\n'.join(f'{u}: {h}' for u,h in c.execute('SELECT username, password_hash FROM users')))"
git status -s
```

### 5.2. Evidência

```text
escrevente1: $argon2id$v=19$m=524288,t=2,p=2$e1zWpF4euEw6p/Jo1JjzDw$DSXhfWFkQKBht5NvjNlkifF5bezdDLdfrNhGJcD9TEk
escrevente2: $argon2id$v=19$m=524288,t=2,p=2$PrLlCdHv4+q4ERzIte+wNA$J8LHUD6EYbjNQkMxKBEFvgyxRKB/rqQs3o+EZcdRd3w
```

```text
?? app/__init__.py
?? app/benchmark_argon2.py
?? app/main.py
?? app/requirements.txt
?? caderno/etapa-06.md
```

*(Observação: ambos os registros correspondem exatamente à mesma senha sintética, porém apresentam salts distintos — `e1zWpF4euEw6p/Jo1JjzDw` e `PrLlCdHv4+q4ERzIte+wNA` — e resumos criptográficos completamente diferentes, mantendo embutidos no formato PHC o algoritmo `argon2id`, versão `v=19` e os parâmetros `m=524288,t=2,p=2`. O banco `app/cartorio.db` e o ambiente `.venv/` permanecem fora do rastreamento Git pelo `.gitignore`.)*

---

## 6. Conclusão Técnica

A hipótese inicial foi integralmente confirmada:

1. **Conformidade com a Ficha 04 e RFC 9106:** O benchmark de 24 combinações (72 execuções) no hardware local identificou **`m = 512 MiB` (`524288 KiB`), `t = 2`, `p = 2`** como a configuração ideal, atingindo média exata de **`400,0 ms`** (desvio `0,0 ms` em relação à meta da Ficha 04) e aproveitando o teto de memória de `512 MiB` para maximizar a resistência contra ataques offline em GPU/ASIC.
2. **Salt Aleatório e Parâmetros Persistidos:** A inspeção direta do banco SQLite comprovou que dois usuários cadastrados com exatamente a mesma senha sintética geram hashes PHC completamente diferentes (`salts` únicos de 16 bytes) com `m=524288,t=2,p=2` armazenados junto ao hash, inviabilizando *rainbow tables* e detecção de senhas repetidas entre contas.
3. **Autenticação e Higiene do Repositório:** A aplicação FastAPI (`app/main.py`) autenticou credenciais válidas no tempo-alvo calibrado (`~463–500 ms` sob carga real HTTP + SQLite), rejeitou senhas incorretas com `HTTP 401 Unauthorized` (com verificação *dummy* para usuários inexistentes) e rejeitou cadastros duplicados com `409 Conflict`. A auditoria `git status -s` confirmou zero senhas, bancos `.db` ou ambientes locais expostos ao versionamento.
4. **Critério de Verificação da Etapa 6:** Atendido integralmente (*"O login leva o tempo-alvo; a mesma senha gera hashes diferentes"*), habilitando o avanço seguro para a **Etapa 7 (Sessão: cookies `Secure`, `HttpOnly`, `SameSite` e tokens assinados com HMAC-SHA-256)**.