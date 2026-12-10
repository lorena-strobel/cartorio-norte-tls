# Caderno de Laboratório - Falha 01: Certificado Expirado e SAN Errado

## 1. Identificação

- **Falha:** 01 — Certificado Expirado (1A) e SAN Errado (1B)
- **Data:** 09/12/2026
- **Horário:** 21:06
- **Autor:** Mateus de Souza Arruda (Pessoa A — Trilha A)
- **Disciplina:** Segurança de Sistemas de Computação (IFMT)
- **Professor:** Ruy de Oliveira
- **Ficha Designada:** **Ficha 04** (`docs.cartorio-norte.lab`)
- **Base Estável de Origem:** tag `v1.0-parte1` (`fa45193`)

---

## 2. Hipótese (escrita antes da execução)

Ao substituir temporariamente a cadeia servida pelo Nginx (`servidor/docker-compose.yml`) por dois certificados defeituosos assinados pela mesma CA Intermediária confiável — primeiro um **certificado já expirado** (`2026-12-08 21:00Z` → `2026-12-09 21:00Z`, com SANs corretos) e depois um **certificado válido por 60 dias porém com SAN divergente** (`DNS:outro-dominio.cartorio-norte.lab`, sem `docs.cartorio-norte.lab`) — esperamos observar:

1. **Cenário 1A (Certificado Expirado):** Todos os três clientes rejeitarão a validade temporal mesmo com a assinatura da CA sendo confiável, porém com diagnósticos e níveis de bloqueio distintos:
   - `openssl s_client` concluirá o handshake TLS 1.3 para inspeção mas reportará `Verify return code: 10 (certificate has expired)`.
   - `curl` abortará a requisição com erro `curl: (60) SSL certificate problem: certificate has expired`.
   - **Firefox** bloqueará rigidamente a página exibindo `SEC_ERROR_EXPIRED_CERTIFICATE` e, devido ao **HSTS** já gravado para `docs.cartorio-norte.lab`, **não permitirá contornar o alerta** (*bypass* bloqueado).
2. **Cenário 1B (SAN Errado):**
   - `openssl s_client` **sem** `-verify_hostname` validará apenas a cadeia (`Verify return code: 0 (ok)`), demonstrando que a checagem de hostname não é habilitada por padrão no `s_client`; ao passar `-verify_hostname docs.cartorio-norte.lab`, falhará com `Verify return code: 62 (hostname mismatch)`.
   - `curl` recusará a conexão com `curl: (60)` indicando que nenhum SAN corresponde a `docs.cartorio-norte.lab`.
   - **Firefox** bloqueará a página exibindo `SSL_ERROR_BAD_CERT_DOMAIN` (também sem opção de exceção devido ao HSTS).
3. **Correção e Reteste:** Ao restaurar `server.chain.pem` original de `v1.0-parte1` e recriar o Nginx, todos os três clientes voltarão a aceitar a conexão (`Verify return code: 0 (ok)`, `HTTP 200 OK` e cadeado válido no Firefox).
