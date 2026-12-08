# Servidor Web Seguro e Laboratório de Falhas Controladas

Projeto prático da disciplina de **Segurança de Sistemas de Computação (IFMT)**.  
O objetivo é construir um ambiente web seguro em laboratório isolado (PKI própria, TLS 1.3 exclusivo, mTLS, CRL, Argon2id, sessões assinadas e cifragem AEAD em repouso) e, em seguida, injetar 7 falhas controladas para observar sintomas, detecção e correção.

## Equipe

- Lorena Strobel Campos
- Mateus de Souza Arruda

**Professor:** Ruy de Oliveira  
**Ficha atribuída:** Ficha 04

---

## Ficha de Configuração (Ficha 04)

| Parâmetro | Especificação |
| :--- | :--- |
| **Domínio principal** | `docs.cartorio-norte.lab` |
| **SANs no certificado** | `docs.cartorio-norte.lab`, `docs-int.cartorio-norte.lab`, IPv6 `fd00::20` |
| **Validade dos certificados** | Raiz: **8 anos** · Intermediária: **4 anos** · Servidor: **60 dias** · Cliente: **14 dias** |
| **Algoritmos de assinatura** | CAs: **ECDSA P-256** (`prime256v1`) · Servidor e Cliente: **ECDSA P-256** (`prime256v1`) |
| **Protocolo TLS** | Somente **TLS 1.3** |
| **Curvas (grupos)** | `X25519` |
| **Suítes de cifra** | `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` |
| **Argon2id (meta)** | **~400 ms** · memória máx. **512 MiB** · **2 threads** (calibrado no hardware da equipe) |

---

## Estrutura do Repositório

```text
.
├── ca/          # Configurações e scripts da CA Raiz, Intermediária, certificados e CRL
├── servidor/    # Configuração do servidor web (TLS 1.3, HSTS, mTLS) e Docker
├── app/         # Aplicação web mínima (login Argon2id, sessão HMAC e upload AEAD)
├── caderno/     # Caderno de laboratório cronológico em Markdown (etapas e falhas)
├── .gitignore   # Bloqueio de chaves privadas, pacotes .p12, .env e segredos
└── README.md
```

---

## Divisão de Responsabilidades

| Fase | Pessoa A (PKI, TLS e Infraestrutura) | Pessoa B (App Web, Criptografia e Segurança de Sessão) | Trabalho em Conjunto |
| :--- | :--- | :--- | :--- |
| **Setup** | — | — | **Etapa 1:** Criar repo Git, pastas, `.gitignore` e `README.md` com a Ficha 04. |
| **Parte 1 (Construção)** | **Etapa 2:** CA Raiz e Intermediária (ECDSA P-256).<br>**Etapa 3:** Certificados do Servidor (SANs + IPv6) e Cliente (PKCS#12).<br>**Etapa 4:** Geração, publicação HTTP e teste da CRL.<br>**Etapa 5:** Docker + Nginx (TLS 1.3, `X25519`, HSTS, mTLS em `/admin`, `testssl.sh`). | **Etapa 6:** App mínima (FastAPI) + script de benchmark Argon2id (20+ testes para ~400 ms, máx. 512 MiB, 2 threads).<br>**Etapa 7:** Cookies (`Secure`, `HttpOnly`, `SameSite`) + Tokens HMAC-SHA-256 com `compare_digest`.<br>**Etapa 8:** Upload/download com envelope encryption (DEK 256 bits + AES-256-GCM + chave mestra fora do repo). | **Integração:** Conectar o proxy reverso (Nginx + Docker da Pessoa A) com a aplicação (Pessoa B) e validar o fluxo completo (`HTTPS` + `/admin` com mTLS + login + upload). Criar tag/commit estável no Git. |
| **Parte 2 (Falhas)** | **Falha 1:** Cert expirado e SAN errado.<br>**Falha 2:** Intermediária sem `pathLen`/`keyUsage`.<br>**Falha 3:** Revogação de cert de cliente + medição de tempo.<br>**Falha 4:** Downgrade para TLS 1.0–1.2 com CBC + `testssl.sh`. | **Falha 5:** Base sintética + script de dicionário (MD5 vs. SHA-256 vs. Argon2id).<br>**Falha 6:** Reuso de nonce no AEAD + prova do XOR.<br>**Falha 7:** Cookie sem flags no Wireshark + forja de token sem HMAC. | **Revisão cruzada:** Cada um revisa os arquivos de `caderno/` do outro para garantir ausência de chaves/senhas vazadas e documentação completa de hipóteses e retestes. |
| **Fechamento e Arguição** | Ensinar à Pessoa B os comandos de OpenSSL, revogação de CRL e edição do Nginx. | Ensinar à Pessoa A o benchmark do Argon2id, validação de HMAC e o script de XOR do nonce. | **Simulado de arguição:** Ambos executam uma vez as falhas do colega na própria máquina e fecham o relatório final (incluindo declaração de uso de IA, se houver). |
