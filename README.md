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
