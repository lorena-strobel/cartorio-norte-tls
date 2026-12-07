# Caderno de Laboratório - Etapa 01: Ambiente e Ficha

## 1. Identificação

- **Etapa:** 01 — Ambiente e Ficha
- **Data:** 30/11/2026
- **Horário:** 19:35
- **Autores:** Lorena Strobel Campos e Mateus de Souza Arruda
- **Disciplina:** Segurança de Sistemas de Computação (IFMT)
- **Professor:** Ruy de Oliveira
- **Ficha Designada:** **Ficha 04**

---

## 2. Hipótese

A estruturação inicial do repositório em pastas canônicas (`ca/`, `servidor/`, `app/`, `caderno/`, `utils/`), associada a um `.gitignore` rigoroso contra segredos e chaves criptográficas, garantirá o isolamento seguro do projeto e impedirá vazamentos acidentais para o versionamento Git. A formalização prévia dos parâmetros da Ficha 04 servirá como baseline imutável para todas as fases subsequentes (emissão de certificados ECDSA, endurecimento do TLS 1.3, mTLS e calibragem do Argon2id), eliminando retrabalho por divergência de configuração.

---

## 3. Parâmetros Mandatórios da Ficha 04

Conforme a especificação oficial do projeto (`utils/(ENUNCIADO)Projeto Servidor Web Seguro.pdf`), a equipe está vinculada exclusivamente aos seguintes parâmetros:

| Parâmetro | Especificação Mandatória | Justificativa / Fundamentação Técnica |
| :--- | :--- | :--- |
| **Domínio Principal** | `docs.cartorio-norte.lab` | Identificador canônico do serviço de documentos do cartório. |
| **SANs no Certificado** | `docs.cartorio-norte.lab`<br>`docs-int.cartorio-norte.lab`<br>IPv6 `fd00::20` | RFC 5280 / RFC 6125: Todo acesso seguro deve validar a extensão *Subject Alternative Name*, cobrindo o domínio externo, a interface interna e o endereço IPv6 fixo de gerência. |
| **Validade dos Certificados** | • Raiz: **8 anos**<br>• Intermediária: **4 anos**<br>• Servidor: **60 dias**<br>• Cliente (mTLS): **14 dias** | Princípio da hierarquia decrescente de validade. Quanto maior a exposição do certificado (servidor e cliente), menor o tempo de vida, reduzindo a janela temporal de exploração em caso de vazamento. |
| **Algoritmos de Assinatura** | CAs: **ECDSA P-256** (`prime256v1`)<br>Servidor e Cliente: **ECDSA P-256** (`prime256v1`) | Chaves assimétricas em curva elíptica NIST P-256 oferecem segurança de 128 bits com operações de assinatura mais rápidas e chaves significativamente menores do que RSA-3072. |
| **Protocolo TLS** | **Somente TLS 1.3** | RFC 8446: Elimina vulnerabilidades históricas (como ataques a cifras CBC, compressão CRIME/BREACH e renegociação insegura) e reduz a latência do handshake (1-RTT). Versões inferiores (TLS 1.2, 1.1, 1.0) devem ser rejeitadas. |
| **Curvas ECDH (Key Exchange)** | `X25519` | Curva de Montgomery (RFC 7748) de alta performance e proteção intrínseca contra ataques de canal lateral (side-channel). |
| **Suítes de Cifra (TLS 1.3)** | `TLS_AES_128_GCM_SHA256`<br>`TLS_AES_256_GCM_SHA384`<br>`TLS_CHACHA20_POLY1305_SHA256` | Todas são cifras AEAD (Authenticated Encryption with Associated Data), garantindo confidencialidade e integridade sem necessidade de MAC separado. |
| **Meta de Tempo Argon2id** | **~400 ms** · Memória máx. **512 MiB** · **2 threads** | RFC 9106: Função de derivação de chave resistente a ataques em GPU e hardware dedicado (ASIC). A meta de ~400 ms penaliza tentativas de força bruta sem degradar excessivamente a experiência do usuário. |

---

## 4. Comandos Exatos Executados

### 4.1. Verificação da estrutura de diretórios do repositório
```bash
ls -la ca servidor app caderno utils
```

### 4.2. Auditoria de chaves privadas e certificados existentes no Git
```bash
find . -name "*.key" -o -name "*.pem" -o -name "*.p12" -o -name "*.pfx"
```

### 4.3. Teste de efetividade das regras do `.gitignore` para segredos
```bash
git check-ignore -v server.key ca.key cert.p12 id_rsa.pem .env master.key
```

---

## 5. Evidências

### 5.1. Saída do comando `ls -la ca servidor app caderno utils`
```text
app:
total 8
drwxrwxr-x 2 spacery spacery 4096 Nov 30 19:31 .
drwxrwxr-x 8 spacery spacery 4096 Nov 30 19:31 ..
-rw-rw-r-- 1 spacery spacery    0 Nov 30 19:31 .gitkeep

ca:
total 8
drwxrwxr-x 2 spacery spacery 4096 Nov 30 19:31 .
drwxrwxr-x 8 spacery spacery 4096 Nov 30 19:31 ..
-rw-rw-r-- 1 spacery spacery    0 Nov 30 19:31 .gitkeep

caderno:
total 8
drwxrwxr-x 2 spacery spacery 4096 Nov 30 19:31 .
drwxrwxr-x 8 spacery spacery 4096 Nov 30 19:31 ..
-rw-rw-r-- 1 spacery spacery    0 Nov 30 19:31 .gitkeep

servidor:
total 8
drwxrwxr-x 2 spacery spacery 4096 Nov 30 19:31 .
drwxrwxr-x 8 spacery spacery 4096 Nov 30 19:31 ..
-rw-rw-r-- 1 spacery spacery    0 Nov 30 19:31 .gitkeep

utils:
total 180
drwxrwxr-x 2 spacery spacery   4096 Nov 30 19:12 .
drwxrwxr-x 8 spacery spacery   4096 Nov 30 19:31 ..
-rw-rw-r-- 1 spacery spacery 173130 Nov 30 19:12 Projeto_Servidor_Web_Seguro.pdf
```

### 5.2. Saída do comando de busca de chaves privadas (`find`)
```text
(Retorno vazio - nenhuma chave privada, certificado ou pacote PKCS#12 encontrado no workspace)
```

### 5.3. Saída do comando `git check-ignore -v`
```text
.gitignore:2:*.key	server.key
.gitignore:2:*.key	ca.key
.gitignore:3:*.p12	cert.p12
.gitignore:5:*.pem	id_rsa.pem
.gitignore:10:*.env	.env
.gitignore:11:master.key	master.key
```

---

## 6. Conclusão Técnica

A hipótese inicial foi integralmente comprovada:
1. As pastas canônicas exigidas (`ca/`, `servidor/`, `app/`, `caderno/`, `utils/`) estão devidamente provisionadas.
2. O arquivo `.gitignore` atua de forma rigorosa bloqueando arquivos com extensões sensíveis (`*.key`, `*.pem`, `*.p12`, `*.pfx`), bem como variáveis de ambiente (`.env`) e chaves mestras (`master.key`).
3. O critério de verificação estipulado pelo professor para a Etapa 1 (*"README com a ficha; nenhuma chave no repositório"*) foi atendido com sucesso, com o repositório higienizado e todos os parâmetros técnicos da Ficha 04 formalizados para guiar a Etapa 2 (Criação da PKI e Autoridade Certificadora).
