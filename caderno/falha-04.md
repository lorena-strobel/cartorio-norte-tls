# Caderno de Laboratório - Falha 04: Versões Antigas de TLS e Suítes Fracas (CBC)

## 1. Identificação

- **Falha:** 04 — Versões antigas de TLS (`TLS 1.0`, `TLS 1.1`, `TLS 1.2`) e suítes fracas (`CBC` / `SHA-1`)
- **Data:** 09/12/2026
- **Horário:** 23:00
- **Autor:** Mateus de Souza Arruda (Pessoa A — Trilha A)
- **Disciplina:** Segurança de Sistemas de Computação (IFMT)
- **Professor:** Ruy de Oliveira
- **Ficha Designada:** **Ficha 04** (`docs.cartorio-norte.lab` · somente TLS 1.3 · `X25519` · `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`)
- **Base Estável de Origem:** `main` (`25dc6ba`, pós `v1.0-parte1`, Falhas 1, 2, 3, 5 e 6)

---

## 2. Hipótese (escrita antes da execução)

Ao flexibilizar temporariamente o bloco HTTPS de `servidor/nginx.conf` — substituindo o TLS 1.3 estrito da Ficha 04 por `ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;`, `ssl_ecdh_curve X25519:prime256v1;` e `ssl_ciphers ECDHE-ECDSA-AES128-SHA:ECDHE-ECDSA-AES256-SHA:ECDHE-ECDSA-AES128-SHA256:ECDHE-ECDSA-AES256-SHA384:@SECLEVEL=0;` (compatíveis com o certificado ECDSA P-256 da Ficha 04 sob OpenSSL 3.5.9) — e recriar o contêiner Nginx:

1. **Antes (Baseline):** O `testssl.sh` (`drwetter/testssl.sh:3.2`) deve reportar `SSLv2`, `SSLv3`, `TLS 1`, `TLS 1.1` e `TLS 1.2` como `not offered`, oferecendo exclusivamente `TLS 1.3` com as 3 suítes AEAD da Ficha 04 (`X25519`), sem alertas em `BEAST` ou `LUCKY13`; `openssl s_client -tls1_2` deve ser recusado.
2. **Durante a injeção:**
   - O `testssl.sh` deverá passar a reportar **`TLS 1` (`offered`, deprecated)**, **`TLS 1.1` (`offered`, deprecated)** e **`TLS 1.2` (`offered`)**, listando as suítes `CBC` (`ECDHE-ECDSA-AES128-SHA`, `ECDHE-ECDSA-AES256-SHA`, `ECDHE-ECDSA-AES128-SHA256`, `ECDHE-ECDSA-AES256-SHA384`) e acusando vulnerabilidades/avisos associados a `CBC` e protocolos legados (`BEAST` em TLS 1.0 e `LUCKY13` em suítes CBC/SHA-1/SHA-256).
   - `openssl s_client` deverá concluir handshakes reais em `-tls1` (`@SECLEVEL=0`), `-tls1_1` (`@SECLEVEL=0`) e `-tls1_2`, negociando explicitamente cifras `CBC`.
3. **Depois (Correção e Reteste):** Ao restaurar `servidor/nginx.conf` exatamente ao estado de `main` e recriar `cartorio-norte-nginx`, o `testssl.sh` deverá voltar a mostrar `TLS 1`, `TLS 1.1` e `TLS 1.2` como `not offered`, zero suítes CBC, zero alertas em `BEAST`/`LUCKY13`, e `openssl s_client` deverá voltar a recusar `-tls1`, `-tls1_1`, `-tls1_2` e `-tls1_3 -groups P-256`, aceitando apenas `-tls1_3 -groups X25519`.
