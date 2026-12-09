# Caderno de Laboratório - Etapa 08: Dados em Repouso (Envelope Encryption + AES-256-GCM)

## 1. Identificação

- **Etapa:** 08 — Dados em Repouso (DEK 256 bits + AEAD AES-256-GCM + KEK Externa)
- **Data:** 08/12/2026
- **Horário:** 22:45–23:15
- **Autora:** Lorena Strobel Campos (Pessoa B — Trilha B)
- **Disciplina:** Segurança de Sistemas de Computação (IFMT)
- **Professor:** Ruy de Oliveira
- **Ficha Designada:** **Ficha 04** (`docs.cartorio-norte.lab`)

---

## 2. Hipótese (escrita antes da execução)

Ao implementar o upload e o download de documentos com **Envelope Encryption** utilizando a biblioteca `cryptography` (`AESGCM` — **AES-256-GCM**), gerando uma **DEK** aleatória de 256 bits e um **nonce** novo de 12 bytes a cada upload, gravando `nonce || ciphertext || tag` em `app/storage/<file_id>.enc` e cifrando a DEK com uma chave mestra (**KEK**) mantida fora do repositório (`MASTER_KEK_PATH`):

1. O conteúdo gravado em disco em `app/storage/<file_id>.enc` será completamente ilegível (sem ocorrência do texto original) e terá tamanho exatamente igual a `tamanho_original + 12 bytes (nonce) + 16 bytes (tag GCM)`.
2. O download legítimo (`GET /download/{file_id}`) com sessão válida decifrará a DEK com a KEK externa, validará a tag AEAD e devolverá exatamente os bytes originais do arquivo.
3. A alteração de **1 único byte** no arquivo cifrado em disco fará a verificação da tag AEAD (`InvalidTag`) falhar imediatamente antes de entregar qualquer byte ao cliente, retornando `HTTP 409 Conflict`, enquanto tanto a KEK externa quanto os arquivos cifrados em `app/storage/` permanecerão fora do Git.

---

## 3. Item 1 — Chave Mestra Externa (KEK) e Upload com Envelope Encryption (`AES-256-GCM`)

Em `app/main.py` foram implementados os endpoints autenticados `POST /upload` e `GET /download/{file_id}` (além de `app/Dockerfile` e `.dockerignore` expondo a porta `8000` conforme `INTEGRACAO.md`):

- **KEK (256 bits):** armazenada fora do repositório em `../cartorio-norte-secrets/master.key` e referenciada via `MASTER_KEK_PATH` (com suporte alternativo a `MASTER_KEK_HEX`).
- **DEK (256 bits):** gerada de forma aleatória (`AESGCM.generate_key(bit_length=256)`) exclusivamente para cada upload e persistida no SQLite apenas **cifrada pela KEK** (com nonce próprio de 12 bytes e `AAD = file_id`).
- **Objeto em disco (`app/storage/<file_id>.enc`):** grava `file_nonce (12 bytes) || ciphertext || tag (16 bytes)` com `AAD = file_id`.

### 3.1. Comandos Executados

Aba 1 (geração da KEK fora do repositório + inicialização do FastAPI na porta `8000`):
```bash
git checkout -b etapa-08
source .venv/Scripts/activate
mkdir -p ../cartorio-norte-secrets
python -c "import secrets; open('../cartorio-norte-secrets/master.key', 'w').write(secrets.token_hex(32))"
export HMAC_SECRET_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")
export MASTER_KEK_PATH="../cartorio-norte-secrets/master.key"
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Aba 2 (criação de documento sintético, login mascarado e dois uploads consecutivos do mesmo conteúdo):
```bash
echo "Certidao sintetica Cartorio Norte - protocolo 2026-0004" > /tmp/certidao.txt
curl -i -s -X POST http://127.0.0.1:8000/login -H "Content-Type: application/json" -d '{"username":"escrevente1","password":"[REDACTED]"}' > /tmp/login8.txt
TOKEN=$(grep -i "^set-cookie:" /tmp/login8.txt | sed -E 's/.*session_token=([^;]+).*/\1/' | tr -d '\r')
echo "Login OK! Tamanho do token: ${#TOKEN}"

# Dois uploads do mesmo arquivo para comprovar DEK e nonce únicos por operação
curl -s -X POST http://127.0.0.1:8000/upload -H "Cookie: session_token=$TOKEN" -F "file=@/tmp/certidao.txt"
curl -s -X POST http://127.0.0.1:8000/upload -H "Cookie: session_token=$TOKEN" -F "file=@/tmp/certidao.txt"
```

### 3.2. Evidência

```text
Login OK! Tamanho do token: 116
{"mensagem":"Arquivo cifrado e armazenado com sucesso.","file_id":"640af56a-e039-4dd2-80c2-c55b92e748b9","filename":"certidao.txt","storage_path":"app/storage/640af56a-e039-4dd2-80c2-c55b92e748b9.enc","algoritmo":"AES-256-GCM","tamanho_original_bytes":56,"tamanho_em_disco_bytes":84}
{"mensagem":"Arquivo cifrado e armazenado com sucesso.","file_id":"4cb4e84e-ce8b-454d-94d7-4ee29c022703","filename":"certidao.txt","storage_path":"app/storage/4cb4e84e-ce8b-454d-94d7-4ee29c022703.enc","algoritmo":"AES-256-GCM","tamanho_original_bytes":56,"tamanho_em_disco_bytes":84}
```

*(Observação: o tamanho em disco de `84 bytes` corresponde exatamente a `56 bytes (plaintext) + 12 bytes (nonce GCM) + 16 bytes (tag de autenticação GCM)`.)*

---

## 4. Item 2 — Verificação de Ilegibilidade em Disco e Download Legítimo

### 4.1. Comandos Executados

```bash
FILE_ID="4cb4e84e-ce8b-454d-94d7-4ee29c022703"
python -c "d1=open('app/storage/640af56a-e039-4dd2-80c2-c55b92e748b9.enc','rb').read(); d2=open('app/storage/$FILE_ID.enc','rb').read(); print('bytes:', len(d2), '| contem texto claro?', b'Cartorio' in d2, '| cifrados diferentes?', d1 != d2); print('hex:', d2.hex())"
curl -i -s "http://127.0.0.1:8000/download/$FILE_ID" -H "Cookie: session_token=$TOKEN"
```

### 4.2. Evidência

```text
bytes: 84 | contem texto claro? False | cifrados diferentes? True
hex: 8db839a950852e5a83538b8327c8fe56e77852b6a5d50075db36b61b2c3a6a8fa59491cf7ca03088ba5ecafd6e1834a3ac6f338021965a6e3d36b2f0d59808de4a03402c6465c828c2cd09498fca6a0128736a42
HTTP/1.1 200 OK
date: Wed, 09 Dec 2026 03:12:18 GMT
server: uvicorn
content-disposition: attachment; filename="certidao.txt"
content-length: 56
content-type: text/plain; charset=utf-8

Certidao sintetica Cartorio Norte - protocolo 2026-0004
```

*(Observação: o arquivo em disco não contém qualquer trecho legível do texto original (`contem texto claro? False`), os dois uploads do mesmo documento produziram bytes cifrados completamente distintos (`cifrados diferentes? True`), e o download legítimo restaurou exatamente os `56 bytes` originais.)*

---

## 5. Item 3 — Teste de Adulteração de 1 Byte (Tag AEAD) e Auditoria do Git

### 5.1. Comandos Executados

```bash
# Inverte 1 único bit no byte de offset 20 do arquivo cifrado em disco
python -c "p='app/storage/$FILE_ID.enc'; d=bytearray(open(p,'rb').read()); d[20]^=1; open(p,'wb').write(d); print('1 byte adulterado no offset 20')"
curl -i -s "http://127.0.0.1:8000/download/$FILE_ID" -H "Cookie: session_token=$TOKEN"
rm -f /tmp/certidao.txt /tmp/login8.txt /tmp/upload8.json
git status -s
```

### 5.2. Evidência

Download após alteração de 1 byte em disco (`409 Conflict`, zero bytes do documento entregues):
```text
1 byte adulterado no offset 20
HTTP/1.1 409 Conflict
date: Wed, 09 Dec 2026 03:14:41 GMT
server: uvicorn
content-length: 98
content-type: application/json

{"detail":"Falha de integridade: arquivo adulterado ou corrompido em disco (tag AEAD inválida)."}
```

Auditoria do Git (`git status -s`):
```text
 M app/main.py
?? .dockerignore
?? app/Dockerfile
?? caderno/etapa-08.md
```

*(Observação: a chave mestra `../cartorio-norte-secrets/master.key` permanece fora do repositório, e os arquivos cifrados em `app/storage/` bem como `app/cartorio.db` e `.venv/` permanecem bloqueados pelo `.gitignore`.)*

---

## 6. Conclusão Técnica

A hipótese inicial foi integralmente confirmada:

1. **Envelope Encryption e Confidencialidade em Repouso:** Cada upload gerou uma DEK aleatória de 256 bits e um nonce exclusivo de 12 bytes, cifrando o documento com **AES-256-GCM** (`cryptography.hazmat.primitives.ciphers.aead.AESGCM`) e protegendo a DEK com a chave mestra externa (`../cartorio-norte-secrets/master.key`). O arquivo em disco apresentou exatamente `84 bytes` (`56 + 12 + 16`), conteúdo completamente ilegível e saída distinta a cada novo upload do mesmo arquivo.
2. **Integridade Autenticada antes da Entrega:** O download legítimo decifrou a DEK e entregou os `56 bytes` originais (`200 OK`), enquanto a inversão de **1 único byte** em disco (`offset 20`) provocou exceção `InvalidTag` na verificação AEAD, abortando imediatamente a operação com `HTTP 409 Conflict` sem entregar nenhum byte adulterado.
3. **Prontidão para o Checkpoint de Integração:** Além da cifragem em repouso, foram incluídos `app/Dockerfile` e `.dockerignore` expondo `0.0.0.0:8000` e suportando `HMAC_SECRET_KEY`, `MASTER_KEK_PATH` e `MASTER_KEK_HEX`, deixando a Trilha B 100% aderente ao `INTEGRACAO.md` e sem nenhum segredo no Git.
4. **Critério de Verificação da Etapa 8:** Atendido integralmente (*"Um byte alterado faz o download falhar; o conteúdo em disco é ilegível"*), encerrando todas as etapas da **Parte 1 (Construção)** na Trilha B e habilitando o **Checkpoint de Integração** com o Nginx + PKI da Trilha A.
