# Declaração e Análise Crítica de Uso de IA (Seção 8 do Enunciado)

## 1. Identificação e Escopo

- **Projeto:** Servidor Web Seguro e Laboratório de Falhas Controladas — **Ficha 04** (`docs.cartorio-norte.lab`)
- **Disciplina:** Segurança de Sistemas de Computação (IFMT) — Prof. Ruy de Oliveira
- **Data de consolidação:** 09/12/2026
- **Trilha documentada neste registro:** **Trilha B** — Lorena Strobel Campos (Etapas 6, 7 e 8; Falhas 5, 6 e 7)
- **Ferramentas de IA declaradas:**
  - **Google Gemini** (organização inicial da divisão de responsabilidades entre Pessoa A e Pessoa B);
  - **Assistente de IA no IDE (Antigravity)** (esclarecimento de dúvidas conceituais, apoio didático na estruturação de scripts/rotas, depuração de comandos Git/shell e conferência contra os requisitos da Ficha 04 e do `INTEGRACAO.md`).

> **Declaração sobre evidências:** Todas as evidências apresentadas nos cadernos de laboratório (`etapa-06.md`, `etapa-07.md`, `etapa-08.md`, `falha-05.md`, `falha-06.md` e `falha-07.md`) — incluindo medições reais de tempo do Argon2id no hardware local, registros no SQLite, respostas HTTP via `curl`, capturas do DevTools, taxas do ataque de dicionário, provas de XOR e captura de pacote HTTP no Wireshark — foram **executadas diretamente na máquina da equipe** (`Windows 11`, `Intel Core i7-1355U`, `15.63 GiB RAM`). A IA não gerou nem simulou nenhuma evidência.

---

## 2. Principais Prompts Utilizados (Trilha B)

| Fase / Etapa | Principal Prompt / Dúvida Conceitual | Uso Dado à Resposta |
| :--- | :--- | :--- |
| **Planejamento (Pós-Etapa 1)** | *"Analise toda a estrutura do projeto e veja que coloquei os arquivos do professor... eu sou a pessoa B, já consigo adiantar alguma coisa sem a parte da pessoa A estar pronta?"* | Entendimento do desacoplamento arquitetural entre o proxy reverso TLS (Trilha A) e a aplicação FastAPI (Trilha B) e atualização da tabela de divisão no `README.md`. |
| **Etapa 6 (Argon2id e Login)** | *"Me explique melhor sobre a Etapa 6... por que tantos testes no meu hardware? Na Ficha 04 diz 'memória máx. 512 MiB', por que escolheu outro valor? Para que serve o script de benchmark e o banco SQLite?"* | Compreensão do papel do Argon2id (lento e custoso em memória contra força bruta offline), do significado de `memória máx. 512 MiB` como teto, da necessidade da calibração empírica (≥ 20 combinações) no hardware real e da persistência local via SQLite. |
| **Etapa 7 (Sessão e HMAC)** | *"Meu colega subiu o `INTEGRACAO.md`... como realizar a Etapa 7 seguindo o contrato de integração? Como conferir os atributos do cookie no navegador?"* | Alinhamento de porta (`8000`), rotas (`/`, `/me`, `/logout`, `/admin` com `X-Client-Cert-DN`), leitura da chave via `HMAC_SECRET_KEY`, comparação em tempo constante (`hmac.compare_digest`) e verificação visual de `HttpOnly`/`Secure`/`SameSite=Lax` no DevTools. |
| **Etapa 8 (Dados em Repouso)** | *"Como fazer a Etapa 8? Como funciona DEK, KEK externa e AES-256-GCM? Como comprovar que 1 byte alterado faz o download falhar?"* | Implementação de *Envelope Encryption* (`AESGCM`), gravação de `nonce || ciphertext || tag` em `app/storage/`, armazenamento externo da KEK (`../cartorio-norte-secrets/master.key`), criação do `app/Dockerfile` + `.dockerignore` e teste de inversão de 1 bit (`409 Conflict` / `InvalidTag`). |
| **Falha 5 (MD5/SHA-256 vs. Argon2id)** | *"O que deve ser realizado na Falha 5 e para que ela serve?"* | Construção do experimento `falhas/falha05_dicionario.py` demonstrando colisões para mesma senha sem sal e comparando tentativas/segundo (`>1,1M x` mais rápido em MD5/SHA-256 do que no Argon2id calibrado). |
| **Falha 6 (Reuso de Nonce AEAD)** | *"Elabore a Falha 6 (nonce reutilizado no AEAD) e explique a segunda parte do reteste."* | Compreensão do modo contador interno do AES-GCM (`C1 XOR C2 = P1 XOR P2`), recuperação de `P2` sem a chave via `(C1 XOR C2) XOR P1` e reteste com `os.urandom(12)`. |
| **Falha 7 (Cookie/Token Desprotegido)** | *"Como fazer a Falha 7, configurar o Wireshark no Windows e filtrar o tráfego da porta vulnerável?"* | Instalação do Wireshark + Npcap, filtro `http && tcp.port == 8001`, captura do cookie em texto claro (`Pacote 8178`), forja de token como `admin` aceita sem HMAC (`200 OK`) e rejeitada com HMAC (`401 Unauthorized`). |
| **Git e Auditoria** | *"Tentei dar `git pull` e não deu certo... confira se todas as etapas e falhas estão de acordo com o documento oficial do professor."* | Resolução de alterações locais com `git stash`, separação de commits por branch (`etapa-06`..`08`, `falha-5`..`7`) e auditoria contínua contra o enunciado e o `.gitignore`. |

---

## 3. Análise Crítica: Onde a IA Errou ou Precisou Ser Corrigida

Conforme exigido na Seção 8 do enunciado, destacamos os erros, limitações e ajustes necessários identificados criticamente ao longo do projeto:

1. **Calibração distorcida em ambiente restrito (Etapa 6):**
   - *O que aconteceu:* Na primeira execução proposta pela IA dentro do ambiente sandboxed, o script coletou erro de permissão ao tentar usar `Get-CimInstance` e calibrou o Argon2id em `m = 192 MiB, t = 2, p = 2` (`387,7 ms`).
   - *Análise e correção:* A equipe descartou os arquivos gerados nessa primeira tentativa e rodou o script diretamente no Git Bash do notebook real. Sem a limitação do ambiente restrito, o hardware atingiu exatamente **`m = 512 MiB (524288 KiB), t = 2, p = 2 → 400,0 ms`** (desvio `0,0 ms`) — dobrando a proteção em memória dentro do teto da Ficha 04 e comprovando por que evidências nunca devem ser coletadas pela IA.
2. **Asserção rígida de latência em CPU híbrida (Etapa 6):**
   - *O que aconteceu:* A IA escreveu um teste automatizado exigindo `verify_time_ms <= 700 ms`, que falhou em execução real por um pico momentâneo de escalonamento em *E-cores*/carga de fundo do Windows no Intel Core i7-1355U.
   - *Análise e correção:* Entendemos que testes determinísticos de tempo em sistemas operacionais multi-tarefa com arquiteturas híbridas precisam considerar a variação do escalonador (e medir médias em múltiplas execuções no benchmark).
3. **Excesso de código gerado de uma vez sem explicação prévia (Etapa 6):**
   - *O que aconteceu:* Inicialmente a IA criou múltiplos arquivos separados (`config.py`, `db.py`, `security.py`, `main.py`, testes) antes de a integrante compreender o papel do Argon2id e do benchmark.
   - *Análise e correção:* Interrompemos a geração, limpamos os arquivos não commitados e reconstruímos a aplicação de forma incremental e enxuta em um único `app/main.py` bem comentado, priorizando o domínio conceitual para a arguição oral.
4. **Desalinhamentos iniciais de infraestrutura (`Caddy` vs. `Nginx` e porta `5000` vs. `8000`):**
   - *O que aconteceu:* No início do projeto, o plano assumia porta `5000`, cabeçalho `X-Client-DN` e uso indiferente de Nginx ou Caddy, sem alertar desde o começo que o binário padrão do Caddy não verifica CRL nativamente.
   - *Análise e correção:* A equipe adotou **Nginx** (com `ssl_crl` nativo) na Trilha A e alinhou toda a Trilha B ao contrato do `INTEGRACAO.md` (`porta 8000`, `X-Client-Cert-DN`, `HMAC_SECRET_KEY`, `MASTER_KEK_PATH` e `app/Dockerfile`).
5. **Erros de portabilidade em comandos de terminal no Windows / Git Bash (Etapas 7 e 8):**
   - *O que aconteceu:* (a) Blocos longos colados de uma vez no Git Bash intercalaram saídas enquanto o Argon2id levava ~475 ms; (b) caminhos `/tmp/...` do Git Bash causaram `FileNotFoundError` ao serem lidos pelo Python nativo do Windows; (c) o caractere `!` dentro de aspas duplas no Bash (`offset 20!`) disparou *history expansion* (`event not found`), cancelando silenciosamente o comando de adulteração de 1 byte até que fosse corrigido.
   - *Análise e correção:* Dividimos os testes em comandos curtos individuais, usamos caminhos relativos dentro do projeto (`app/storage/...`) e removemos `!` de strings em aspas duplas no Bash, validando sempre a saída real antes de documentar.
6. **Filtro amplo demais no Wireshark (Falha 7):**
   - *O que aconteceu:* O filtro inicial `http` sugerido pela IA capturou dezenas de requisições `GET /healthz` de outros processos locais em loopback, poluindo a tela.
   - *Análise e correção:* Refinamos o filtro para `http && tcp.port == 8001`, isolando exclusivamente os pacotes HTTP do servidor vulnerável da Falha 7 (`Pacote 8178`).
7. **Conflitos de sobrescrita entre edições automatizadas e abas abertas no VS Code:**
   - *O que aconteceu:* Edições diretas no disco enquanto arquivos permaneciam abertos no editor causaram duplicação de seções no `etapa-06.md`, reversão temporária do `app/main.py` antes do commit da `etapa-07` e truncamento momentâneo do `etapa-08.md`.
   - *Análise e correção:* A revisão manual com `git status`, `git diff` e leitura dos arquivos antes de cada PR detectou e corrigiu todos os casos antes do merge final.
8. **Pontos de endurecimento adicionais encontrados na revisão cruzada (Integração `v1.0-parte1`):**
   - *O que aconteceu:* O `app/main.py` inicial não sanitizava aspas no cabeçalho `Content-Disposition`, não repetia as flags de segurança no `delete_cookie` do `/logout` e não aplicava checagem redundante de `X-Client-Verify == "SUCCESS"` dentro do `/admin`.
   - *Análise e correção:* Todos os três pontos foram corrigidos em revisão cruzada no commit `8a5167a` durante o Checkpoint de Integração.

---

## 4. Registro da Trilha A (Pessoa A — Mateus de Souza Arruda)

*(Seção reservada para o Mateus complementar, na Sprint 3, eventuais prompts conceituais e análise crítica referentes às Etapas 2–5, Integração e Falhas 1–4 antes da consolidação do relatório final.)*
