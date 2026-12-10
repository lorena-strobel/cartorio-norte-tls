# Caderno de Laboratório - Falha Controlada 05: Hashes MD5 e SHA-256 sem Sal

## 1. Identificação

- **Falha:** 05 — Hashes MD5 ou SHA-256 sem sal vs. Argon2id
- **Data:** 09/12/2026
- **Horário:** 21:25–21:40
- **Autora:** Lorena Strobel Campos (Pessoa B — Trilha B)
- **Disciplina:** Segurança de Sistemas de Computação (IFMT)
- **Professor:** Ruy de Oliveira
- **Ficha Designada:** **Ficha 04** (Argon2id calibrado: `~400 ms` · `m = 512 MiB` · `t = 2` · `p = 2`)
- **Base estável de partida:** Tag `v1.0-parte1` (`main` @ `fa45193`)

---

## 2. Hipótese (escrita antes da execução)

Ao armazenar senhas sintéticas usando funções de hash criptográficas rápidas e sem sal (**MD5** e **SHA-256**), esperamos observar duas vulnerabilidades críticas em caso de vazamento do banco de dados:

1. **Ausência de sal:** duas contas cadastradas com exatamente a mesma senha (`escrevente1` e `escrevente2`) produzirão **hashes idênticos** em MD5 e SHA-256, expondo senhas duplicadas e permitindo que um único cálculo por palavra do dicionário quebre simultaneamente todas as contas (além de viabilizar *rainbow tables*).
2. **Velocidade extrema em força bruta/dicionário:** um script simples em Python atingirá **centenas de milhares de tentativas por segundo** em MD5 e SHA-256, quebrando todas as senhas sintéticas da base em frações de segundo; em contraste, o **Argon2id calibrado da Ficha 04** (`512 MiB`, `t=2`, `p=2`, sal aleatório de 16 bytes) gerará hashes distintos para a mesma senha e limitará o atacante a cerca de **~2 a 3 tentativas por segundo** (ou menos sob carga sustentada de memória), tornando ataques de dicionário de larga escala impraticáveis.

---

## 3. Injeção da Falha e Execução

Na branch isolada `falha-5` (criada a partir da versão estável `v1.0-parte1`), foi criado o script de experimento controlado `falhas/falha05_dicionario.py`, construindo uma base sintética com 5 contas fictícias (`escrevente1` e `escrevente2` compartilhando a mesma senha sintética, além de `estagiario1`, `auditor1` e `tabeliao1`) nos três esquemas (**MD5 sem sal**, **SHA-256 sem sal** e **Argon2id** `512 MiB, t=2, p=2`) e executando um ataque de dicionário próprio com **50.000 candidatos** nos hashes rápidos e uma amostra controlada de **10 tentativas** no Argon2id para medir a taxa real em **tentativas por segundo**.

### 3.1. Comandos Executados

```bash
git checkout -b falha-5
source .venv/Scripts/activate
python falhas/falha05_dicionario.py
```

---

## 4. Evidência

### 4.1. Colisão de Hashes para Mesma Senha (`escrevente1` vs. `escrevente2`)

```text
=== 1. Gerando base sintética nos 3 esquemas ===

--- Comparação de mesma senha (escrevente1 vs escrevente2) ---
MD5 (sem sal)     -> iguais? True
  escrevente1: 786b72df60a7f4e0b246c221b19eaff5
  escrevente2: 786b72df60a7f4e0b246c221b19eaff5
SHA-256 (sem sal) -> iguais? True
  escrevente1: a3598741653db859a3845b50b888a521bd1674aeb5911b789f4bb9ddf1164570
  escrevente2: a3598741653db859a3845b50b888a521bd1674aeb5911b789f4bb9ddf1164570
Argon2id (c/ sal) -> iguais? False
  escrevente1: $argon2id$v=19$m=524288,t=2,p=2$UwHSEDZhZbh8OpEO12C2IQ$a9c+IUo3zJCImYuHe1wjSCOZKusKw2mz+d58RpD7mEA
  escrevente2: $argon2id$v=19$m=524288,t=2,p=2$elYiCRByW8ueRfBTPL/cJg$RX8NstKSFrCN49ws3TPFmaPaxfGnNm7HEif5kmX1JJU
```

### 4.2. Taxa de Ataque de Dicionário (Tentativas por Segundo)

| Esquema | Sal | Mesma senha = mesmo hash? | Tentativas medidas | Tempo medido | Tentativas/s | Quebradas | Est. 50.000 senhas | Est. 1.000.000 senhas |
| :--- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| **MD5 (sem sal)** | Não | Sim (VULNERÁVEL) | 50.000 | 0.1335 s | **374.518,1** | 5/5 | 133,5 ms | 2,67 s |
| **SHA-256 (sem sal)** | Não | Sim (VULNERÁVEL) | 50.000 | 0.1204 s | **415.364,5** | 5/5 | 120,4 ms | 2,41 s |
| **Argon2id (512 MiB, t=2, p=2)** | Sim (16 B) | Não (SEGURO) | 10 | 31.1669 s | **0,3** | 0/5 (amostra de 10) | 1,8 dias | 36,1 dias |

```text
=== 3. Fator de desaceleração do Argon2id (Ficha 04) ===
MD5 é ~1,167,257x mais rápido para o atacante do que o Argon2id calibrado.
SHA-256 é ~1,294,563x mais rápido para o atacante do que o Argon2id calibrado.
```

*(Observações técnicas relevantes: **(a)** o SHA-256 superou o MD5 em velocidade (`415 mil` vs. `374 mil tentativas/s`) porque o processador Intel Core i7 de 13ª geração dispõe de aceleração em hardware **Intel SHA-NI**; **(b)** em execuções sequenciais sustentadas alocando `512 MiB` repetidamente, o Argon2id caiu para `~0,32 tentativas/s`, agravando ainda mais o custo para o atacante — e, como cada conta tem sal próprio de 16 bytes, atacar as 5 contas exigiria 5x esse esforço, ~180 dias para 1 milhão de candidatos!)*

---

## 5. Correção e Reteste

Como a falha foi simulada em script isolado (`falhas/falha05_dicionario.py`) sem introduzir MD5/SHA-256 no fluxo de produção, a correção consiste em garantir que a aplicação oficial (`app/main.py`) utilize **exclusivamente Argon2id (`Type.ID`) com sal aleatório de 16 bytes e parâmetros calibrados (`512 MiB, t=2, p=2`)** para qualquer cadastro/login, proibindo hashes rápidos sem sal no armazenamento de senhas.

### 5.1. Comandos de Auditoria e Reteste

```bash
grep -nE "PasswordHasher|Type\.ID|md5|sha256" app/main.py
git status -s
```

### 5.2. Evidência do Reteste

```text
25:from argon2 import PasswordHasher, Type
46:ph = PasswordHasher(
52:type=Type.ID,
113:"""Cria token '<payload_base64url>.<assinatura_hmac_sha256>' com usuário e expiração."""
124:hashlib.sha256,
143:hashlib.sha256,
--- git status ---
?? caderno/falha-05.md
?? falhas/
```

*(Confirmado: `app/main.py` não possui qualquer uso de `md5`; `hashlib.sha256` é usado exclusivamente no `HMAC-SHA-256` dos tokens de sessão da Etapa 7, enquanto o armazenamento de senhas utiliza apenas `PasswordHasher(..., memory_cost=524288, time_cost=2, parallelism=2, salt_len=16, type=Type.ID)`, mantendo os hashes de `escrevente1` e `escrevente2` distintos e a taxa de ataque ~1,1 a 1,3 milhão de vezes menor.)*

---

## 6. Conclusão Técnica

A hipótese foi **integralmente confirmada**:

1. **Vulnerabilidade de Hashes Rápidos sem Sal:** Tanto MD5 quanto SHA-256 sem sal produziram hashes idênticos para `escrevente1` e `escrevente2` (mesma senha sintética) e permitiram quebrar **5/5 contas** em um dicionário de 50.000 palavras em apenas **`133,5 ms`** (`374.518,1 tentativas/s` no MD5) e **`120,4 ms`** (`415.364,5 tentativas/s` no SHA-256 acelerado por SHA-NI).
2. **Eficácia do Argon2id (Ficha 04):** Com `m = 512 MiB`, `t = 2`, `p = 2` e sal CSPRNG de 16 bytes, o Argon2id gerou hashes completamente diferentes para a mesma senha e derrubou o atacante para **`~0,3 tentativas/s`** — **mais de 1,1 milhão de vezes mais lento** que MD5 e SHA-256, exigindo ~36 dias por conta para 1 milhão de tentativas mesmo sem considerar paralelismo bloqueado por memória.
3. **Critério de Verificação da Falha 5:** Atendido integralmente (*"Script próprio de dicionário: tentativas por segundo em cada esquema"*), com aplicação oficial validada usando exclusivamente Argon2id.
