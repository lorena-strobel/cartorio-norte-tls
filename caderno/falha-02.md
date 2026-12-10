# Caderno de Laboratório - Falha 02: Intermediária sem `pathLen` e `keyUsage`

## 1. Identificação

- **Falha:** 02 — Intermediária sem `pathLen` e `keyUsage`
- **Data:** 09/12/2026
- **Horário:** 21:51
- **Autor:** Mateus de Souza Arruda (Pessoa A — Trilha A)
- **Disciplina:** Segurança de Sistemas de Computação (IFMT)
- **Professor:** Ruy de Oliveira
- **Ficha Designada:** **Ficha 04** (`docs.cartorio-norte.lab`)
- **Base Estável de Origem:** `main` (`607c1e3`, pós `v1.0-parte1` e Falha 1)

---

## 2. Hipótese (escrita antes da execução)

Ao criar uma segunda CA Intermediária assinada pela nossa CA Raiz offline contendo apenas `basicConstraints = critical, CA:TRUE` — **omitindo deliberadamente `pathlen:0`** e **omitindo integralmente a extensão `keyUsage` (`keyCertSign`, `cRLSign`)** — e emitir por ela um certificado válido de servidor (`docs.cartorio-norte.lab`, 60 dias, SANs da Ficha 04) servido pelo Nginx:

1. **Risco estrutural da ausência de `pathlen:0`:** A intermediária deixa de estar restrita a assinar apenas certificados folha, podendo tecnicamente emitir sub-CAs arbitrárias em cascata (aumentando o raio de impacto caso seja comprometida).
2. **Divergência real entre clientes TLS (RFC 5280 §4.2.1.3 — ausência de `keyUsage`):**
   - Validadores permissivos que não ativam `X509_V_FLAG_X509_STRICT` por padrão (`openssl s_client` padrão, `curl` e `node` v24) deverão **aceitar** a cadeia (`Verify return code: 0 (ok)` / `HTTP 200 OK`) porque `CA:TRUE` está presente e `keyUsage` está ausente (não conflitante).
   - Validadores estritos RFC 5280 (`openssl s_client -x509_strict` e **`python3` 3.14**, que ativa `VERIFY_X509_STRICT` por padrão em `ssl.create_default_context()`) deverão **rejeitar** a cadeia apontando ausência de `keyUsage` na CA intermediária (`CA cert does not include key usage extension` / erro 24).
   - O **Firefox** (motor independente **NSS / `mozilla::pkix`**) será testado empiricamente para verificar se adota postura permissiva ou estrita frente a uma intermediária com `CA:TRUE` sem `keyUsage`.
3. **Correção e Reteste:** Ao remover a segunda intermediária, restaurar a cadeia oficial (emitida pela intermediária com `CA:TRUE, pathlen:0` e `keyUsage: Certificate Sign, CRL Sign`) e recriar o Nginx, **todos os 5 clientes** (inclusive `-x509_strict` e Python 3.14) deverão aceitar unanimemente a conexão.
