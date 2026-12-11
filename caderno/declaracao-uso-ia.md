# Declaração e Análise Crítica de Uso de IA (Seção 8 do Enunciado)

## 1. Identificação e Escopo

- **Projeto:** Servidor Web Seguro e Laboratório de Falhas Controladas — **Ficha 04** (`docs.cartorio-norte.lab`)
- **Disciplina:** Segurança de Sistemas de Computação (IFMT) — Prof. Ruy de Oliveira
- **Data de consolidação:** 09–10/12/2026
- **Trilhas documentadas neste registro:**
  - **Trilha A** — Mateus de Souza Arruda (Etapas 1–5, Checkpoint de Integração, Falhas 1–4 e Relatório Final em LaTeX);
  - **Trilha B** — Lorena Strobel Campos (Etapa 1, Etapas 6–8, Checkpoint de Integração e Falhas 5–7).
- **Ferramentas de IA declaradas:**
  - **Google Gemini** (organização inicial da divisão de responsabilidades entre Pessoa A e Pessoa B);
  - **Assistente de IA no IDE (Antigravity)** — usado na Trilha B (esclarecimento de dúvidas conceituais, apoio didático na estruturação de scripts/rotas, depuração de comandos Git/shell e conferência contra os requisitos da Ficha 04 e do `INTEGRACAO.md`);
  - **Assistente de IA em linha de comando (Antigravity CLI)** — usado na Trilha A (planejamento por etapa/falha, revisão de arquivos `openssl.cnf` e `nginx.conf`, auditoria de segurança do `.gitignore`, organização do contrato `INTEGRACAO.md` e diagramação ABNT em LaTeX).

> **Declaração sobre evidências:** Todas as evidências apresentadas nos cadernos de laboratório foram **executadas diretamente nas máquinas reais da equipe**:
> - **Trilha A (`etapa-01.md` a `etapa-05.md`, `integracao-parte-1.md`, `falha-01.md` a `falha-04.md`):** comandos `OpenSSL 3.5.5`, Docker Desktop (`nginx/1.31.10` + FastAPI), `drwetter/testssl.sh:3.2`, `curl 8.18.0`, `Python 3.14`, `Node.js v24` e navegador `Firefox` executados diretamente na máquina **Linux (Ubuntu)** do Mateus, com todas as passphrases da CA Raiz offline, CA Intermediária e `.p12` digitadas manualmente no terminal local fora do contexto da IA.
> - **Trilha B (`etapa-06.md` a `etapa-08.md`, `falha-05.md` a `falha-07.md`):** medições reais de tempo do Argon2id no hardware local, registros no SQLite, respostas HTTP via `curl`, capturas do DevTools, taxas do ataque de dicionário, provas de XOR e captura de pacote HTTP no Wireshark executados diretamente na máquina da Lorena (**Windows 11**, `Intel Core i7-1355U`, `15.63 GiB RAM`).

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

### 4.1. Principais Prompts Utilizados (Trilha A)

| Fase / Etapa | Principal Prompt / Dúvida Conceitual | Uso Dado à Resposta |
| :--- | :--- | :--- |
| **Setup e Etapa 1** | *"Analise o documento do professor... modele para este workspace `rules` seguindo explicitamente as ordens mantidas no documento... crie as pastas necessárias e atualize as regras com o planejamento da dupla."* | Criação das regras locais de aderência estrita à Ficha 04 (`GEMINI.md` mantido fora do Git via `.git/info/exclude`), estrutura canônica (`ca/`, `servidor/`, `app/`, `caderno/`), `.gitignore` restritivo e `caderno/etapa-01.md`. |
| **Etapa 2 (PKI e Distribuição de Chaves)** | *"Modele o plano da Etapa 2 por commit e branch... como a Lorena terá as minhas chaves privadas geradas? Ou cada um terá chaves próprias? O que o enunciado diz?"* | Emissão da CA Raiz ECDSA P-256 (8 anos, chave isolada offline em `../cartorio-norte-root-ca-offline/ca.key.pem`) e da Intermediária (4 anos, `pathlen:0`), definindo o fluxo em que passphrases são digitadas apenas no terminal do aluno e nunca trafegam no Git. |
| **Etapa 3 (Certificados Servidor e mTLS)** | *"Modele o plano da Etapa 3 (Certificados de Servidor e Cliente mTLS) com um commit por item do enunciado."* | Emissão do certificado do servidor (60 dias, `serverAuth`, SANs `docs.cartorio-norte.lab`, `docs-int.cartorio-norte.lab` e IPv6 `fd00::20`), montagem de `server.chain.pem` e geração local da chave/certificado mTLS do administrador (14 dias, exportado em `admin.p12` com senha). |
| **Etapa 4 (CRL e Escolha Nginx vs. Caddy)** | *"Modele o plano da Etapa 4 (CRL)... Não seria possível utilizarmos o Caddy em Docker por ser mais fácil de configurar do que o Nginx?"* | Análise técnica comparando suporte nativo a CRL (`ssl_crl`) e TLS 1.0–1.2 para a Falha 4, consolidando a decisão da dupla pelo **Nginx**; definição da política de CRL de `7 dias + reemissão imediata`, inclusão de CDP nos certificados e teste de revogação do descartável (`serial=1004`). |
| **Etapa 5 (Nginx, `testssl.sh` e `INTEGRACAO.md`)** | *"O que é o `testssl.sh`, ele precisa estar no repositório?... Formularize um Markdown na raiz explicando exatamente o alinhamento que a Lorena deve seguir."* | Implantação do Nginx em Docker (`:ro`, TLS 1.3 exclusivo, `X25519`, 3 suítes AEAD da Ficha 04, HSTS e mTLS + CRL full-chain em `/admin`), auditoria via `drwetter/testssl.sh:3.2`, validação no Firefox e documentação do contrato `INTEGRACAO.md`. |
| **Integração (`v1.0-parte1`)** | *"A Lorena comentou acerca do SQLite para guardar as senhas — o que isso significa?... Verifique o que falta antes de iniciarmos as falhas."* | Revisão cruzada e endurecimento de `app/main.py` (`Content-Disposition`, `/logout`, defesa em profundidade em `/admin`), integração Nginx + FastAPI em Docker, validação definitiva do cookie `Secure` em HTTPS no Firefox e congelamento da tag `v1.0-parte1`. |
| **Falhas 1 a 4 (`falha-1`..`falha-4`)** | *"Modele o plano de cada falha (1 a 4) por commit... É necessário restaurar ao estado seguro a cada falha?... Seria adequado realizar um `rebase` antes na minha branch?"* | Execução isolada por branch com hipótese prévia, evidências reais e restauração ao estado seguro: expirado/SAN errado + HSTS (`falha-1`), intermediária sem `pathLen`/`keyUsage` em 5 clientes TLS (`falha-2`), revogação de `serial=1003` + medição de tempo + remediação RFC 5280 `serial=1008` (`falha-3`) e downgrade temporário TLS 1.0–1.2 CBC + `testssl.sh` antes/depois (`falha-4`). |
| **Relatório Final (LaTeX / ABNT)** | *"Como o documento do professor orienta o relatório?... Concordamos que o relatório será em PDF exportado do LaTeX (ABNT) com linguagem acessível e autocontida."* | Mapeamento das 4 exigências explícitas do enunciado, organização do projeto LaTeX em `relatorio/` (perfil ABNT NBR 10719:2015), compilação reproduzível com `XeLaTeX` e inspeção visual página por página. |

### 4.2. Análise Crítica: Onde a IA Errou ou Precisou Ser Corrigida (Trilha A)

1. **Brecha inicial no `.gitignore` para chaves em `public/` (Etapa 2):**
   - *O que aconteceu:* A regra inicial `!**/public/*.pem` permitiria que uma chave privada nomeada como `*.key.pem` dentro de `public/` escapasse do bloqueio do `.gitignore`.
   - *Análise e correção:* Na auditoria da Etapa 2, restringimos a exceção estritamente a `!**/public/*.cert.pem`, `!**/public/*.chain.pem` e `!**/public/*.crl.pem`, posicionando `*key*.pem` e `**/private/` após as exceções e auditando continuamente com `git ls-files`.
2. **Bloqueio de reemissão por `unique_subject = yes` e permissões `444`/`400` (Etapa 4):**
   - *O que aconteceu:* Ao reemitir certificados do servidor e cliente com o mesmo *Subject DN* após incluir a extensão `CRL Distribution Points`, o OpenSSL rejeitaria a reemissão com `unique_subject = yes`, e sobrescrever arquivos travados em `444`/`400` gerava `Permission denied`.
   - *Análise e correção:* Configuramos `unique_subject = no` em `ca/intermediate/openssl.cnf` e `ca/intermediate/index.txt.attr` e passamos a liberar permissões (`chmod 644`/`600`) antes de sobrescrever e restaurar `444`/`400` em seguida.
3. **Falha inicial do `ssl_crl` no Nginx sem CRL da CA Raiz (Etapa 5):**
   - *O que aconteceu:* Montando apenas `intermediate.crl.pem` no `ssl_crl`, o Nginx falhou na validação mTLS com `error 3 at 1 depth lookup: unable to get certificate CRL` porque o OpenSSL no Nginx ativa `X509_V_FLAG_CRL_CHECK_ALL`, exigindo CRL para cada nível da cadeia.
   - *Análise e correção:* Emitimos `ca/root/public/ca.crl.pem` (validade de 365 dias) usando a CA Raiz offline e concatenamos `intermediate.crl.pem + ca.crl.pem` em `ca/intermediate/public/ca-bundle.crl.pem`.
4. **Tag `drwetter/testssl.sh:latest` inexistente no Docker Hub (Etapa 5):**
   - *O que aconteceu:* O comando inicial sugerido com `:latest` falhou no `docker pull` por não existir essa tag na imagem oficial.
   - *Análise e correção:* Fixamos a tag versionada validada `drwetter/testssl.sh:3.2`, utilizada na Etapa 5 e na Falha 4.
5. **Previsão de `error 24` versus `error 92` real no OpenSSL 3.5.5 (Falha 2):**
   - *O que aconteceu:* Na hipótese prévia da Falha 2, antecipou-se que os validadores estritos retornariam `error 24` (*invalid CA certificate*) ao rejeitar a intermediária sem `keyUsage`.
   - *Análise e correção:* A execução real no OpenSSL 3.5.5 (`-x509_strict`) e no Python 3.14 (`VERIFY_X509_STRICT`) retornou o código mais específico **`error 92`** (*CA cert does not include key usage extension*), registrado integralmente em `caderno/falha-02.md` mantendo a hipótese original intacta para rastreabilidade científica.
6. **Quebra de comando multilinha no `zsh` e cache de tamanho `virtiofs` no `nginx -s reload` (Falha 3):**
   - *O que aconteceu:* (a) Espaços após `\` ao colar um comando encadeado no `zsh` interromperam o fluxo logo após `openssl ca -revoke`; (b) o plano previu que sobrescrever `ca-bundle.crl.pem` *in-place* preservaria o *inode* e permitiria `nginx -s reload`, porém no Docker Desktop (`virtiofs`) o arquivo cresceu de `966 B` para `1015 B` no host enquanto o contêiner manteve `966 B` em cache, truncando o rodapé PEM (`PEM_read_bio_X509_CRL() failed: bad end line`).
   - *Análise e correção:* Passamos a usar comandos em linha única à prova de `zsh` e a recriar o contêiner (`docker compose up -d --force-recreate nginx`) ao atualizar CRL ou `nginx.conf`, documentando o comportamento real do `virtiofs` no caderno e no relatório.
7. **Restrições padrão do OpenSSL 3.5.9 bloqueando o downgrade controlado (Falha 4):**
   - *O que aconteceu:* Apenas incluir `TLSv1 TLSv1.1` em `servidor/nginx.conf` não habilita a negociação no OpenSSL 3.5.9 com certificado ECDSA P-256, pois `@SECLEVEL=2` bloqueia TLS 1.0/1.1 e essas versões não negociam `X25519`.
   - *Análise e correção:* Adicionamos temporariamente `@SECLEVEL=0`, `prime256v1` e suítes `ECDHE-ECDSA-*` CBC apenas durante a janela da Falha 4, comprovando `BEAST` e `LUCKY13` no `testssl.sh` antes de restaurar o TLS 1.3 exclusivo da Ficha 04.
8. **Ajustes técnicos detectados na auditoria do relatório em LaTeX (Relatório Final):**
   - *O que aconteceu:* (a) Na edição de `caderno/falha-04.md`, um bloco-alvo repetido duplicou temporariamente as seções finais (corrigido imediatamente antes do push); (b) `lualatex` falhou no host por ausência do módulo `luaotfload-main`, e a primeira renderização em `xelatex` apresentou rótulo `Lista de Quadros` nos quadros, estouro em três tabelas numéricas e sobreposição de rótulos no diagrama TikZ; (c) o `.gitignore` global (`*.pdf`) ocultou inicialmente o PDF final compilado.
   - *Análise e correção:* Migramos para `XeLaTeX`, corrigimos o rótulo (`Quadro 1–5`) e a numeração sequencial ABNT, convertemos as tabelas para `tabularx`, ampliamos o diagrama TikZ, inspecionamos visualmente as páginas geradas via `pdftoppm` e criamos a exceção pontual `!relatorio/relatorio-cartorio-norte-ficha04.pdf` no `.gitignore`.
