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

---

## 3. Baseline (`testssl.sh` Antes) e Injeção Temporária (TLS 1.0, 1.1 e 1.2 com CBC)

### 3.1. Comandos Executados

```bash
# 1. Baseline ANTES da injeção (TLS 1.3 exclusivo da Ficha 04)
openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab \
  -CAfile ca/root/public/ca.cert.pem -tls1_2 </dev/null

NGINX_IP=$(docker inspect -f '{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' cartorio-norte-nginx)
docker run --rm --network servidor_default \
  --add-host "docs.cartorio-norte.lab:${NGINX_IP}" \
  -v "$PWD/ca/root/public/ca.cert.pem:/ca.pem:ro" \
  drwetter/testssl.sh:3.2 --color 0 --quiet --add-ca /ca.pem \
  --protocols --cipher-per-proto --beast --lucky13 \
  https://docs.cartorio-norte.lab:443

# 2. Injeção em servidor/nginx.conf (TLS 1.0/1.1/1.2/1.3 + X25519:prime256v1 + suítes CBC ECDSA @SECLEVEL=0)
#    e recriação do contêiner Nginx
docker compose -f servidor/docker-compose.yml up -d --force-recreate nginx

# 3. Provas de handshake em TLS 1.0, 1.1 e 1.2 com suítes CBC + auditoria testssl.sh DURANTE a falha
openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab -CAfile ca/root/public/ca.cert.pem -tls1 -cipher 'ALL:@SECLEVEL=0' </dev/null
openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab -CAfile ca/root/public/ca.cert.pem -tls1_1 -cipher 'ALL:@SECLEVEL=0' </dev/null
openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab -CAfile ca/root/public/ca.cert.pem -tls1_2 </dev/null

NGINX_IP=$(docker inspect -f '{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' cartorio-norte-nginx)
docker run --rm --network servidor_default \
  --add-host "docs.cartorio-norte.lab:${NGINX_IP}" \
  -v "$PWD/ca/root/public/ca.cert.pem:/ca.pem:ro" \
  drwetter/testssl.sh:3.2 --color 0 --quiet --add-ca /ca.pem \
  --protocols --cipher-per-proto --beast --lucky13 \
  https://docs.cartorio-norte.lab:443
```

*(Nota técnica: no `nginx:alpine` com OpenSSL 3.5.9 e certificado ECDSA P-256, foi necessário adicionar `@SECLEVEL=0` e `prime256v1` junto a `ECDHE-ECDSA-*` CBC apenas durante a janela da falha, pois o `@SECLEVEL=2` padrão do OpenSSL 3 bloqueia TLS 1.0/1.1 e essas versões não negociam `X25519`.)*

### 3.2. Evidência — `testssl.sh` ANTES da Falha (Estado Seguro)

```text
=== openssl s_client -tls1_2 (RECUSADO) ===
error:0A00042E:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version:SSL alert number 70
New, (NONE), Cipher is (NONE)

=== testssl.sh ANTES (03:00:49 GMT) ===
 SSLv2      not offered (OK)
 SSLv3      not offered (OK)
 TLS 1      not offered
 TLS 1.1    not offered
 TLS 1.2    not offered
 TLS 1.3    offered (OK): final

 BEAST (CVE-2011-3389)                     not vulnerable (OK), no SSL3 or TLS1
 LUCKY13 (CVE-2013-0169), experimental     not vulnerable (OK)

TLSv1.3
 x1302   TLS_AES_256_GCM_SHA384            ECDH 253   AESGCM      256      TLS_AES_256_GCM_SHA384
 x1303   TLS_CHACHA20_POLY1305_SHA256      ECDH 253   ChaCha20    256      TLS_CHACHA20_POLY1305_SHA256
 x1301   TLS_AES_128_GCM_SHA256            ECDH 253   AESGCM      128      TLS_AES_128_GCM_SHA256
```

### 3.3. Evidência — `openssl s_client` e `testssl.sh` DURANTE a Falha (TLS 1.0–1.2 + CBC)

```text
=== openssl s_client (HANDSHAKES LEGADOS ACEITOS) ===
--- TLS 1.0 ---
New, TLSv1.0, Cipher is ECDHE-ECDSA-AES128-SHA
Protocol: TLSv1
Verify return code: 0 (ok)

--- TLS 1.1 ---
New, TLSv1.0, Cipher is ECDHE-ECDSA-AES128-SHA
Protocol: TLSv1.1
Verify return code: 0 (ok)

--- TLS 1.2 ---
New, TLSv1.0, Cipher is ECDHE-ECDSA-AES128-SHA
Protocol: TLSv1.2
Verify return code: 0 (ok)

=== testssl.sh DURANTE (03:01:34 GMT) ===
 SSLv2      not offered (OK)
 SSLv3      not offered (OK)
 TLS 1      offered (deprecated)
 TLS 1.1    offered (deprecated)
 TLS 1.2    offered (OK)
 TLS 1.3    offered (OK): final

 Testing vulnerabilities
 BEAST (CVE-2011-3389)                     TLS1: ECDHE-ECDSA-AES128-SHA
                                                 ECDHE-ECDSA-AES256-SHA
                                           VULNERABLE -- but also supports higher protocols TLSv1.1 TLSv1.2 (likely mitigated)
 LUCKY13 (CVE-2013-0169), experimental     potentially VULNERABLE, uses obsolete cipher block chaining ciphers with TLS, see server prefs.

Hexcode  Cipher Suite Name (OpenSSL)       KeyExch.   Encryption  Bits     Cipher Suite Name (IANA/RFC)
-----------------------------------------------------------------------------------------------------------------------------
TLSv1
 xc00a   ECDHE-ECDSA-AES256-SHA            ECDH 256   AES         256      TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
 xc009   ECDHE-ECDSA-AES128-SHA            ECDH 256   AES         128      TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
TLSv1.1
 xc00a   ECDHE-ECDSA-AES256-SHA            ECDH 256   AES         256      TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
 xc009   ECDHE-ECDSA-AES128-SHA            ECDH 256   AES         128      TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
TLSv1.2
 xc024   ECDHE-ECDSA-AES256-SHA384         ECDH 256   AES         256      TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384
 xc00a   ECDHE-ECDSA-AES256-SHA            ECDH 256   AES         256      TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
 xc023   ECDHE-ECDSA-AES128-SHA256         ECDH 256   AES         128      TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256
 xc009   ECDHE-ECDSA-AES128-SHA            ECDH 256   AES         128      TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
TLSv1.3
 x1302   TLS_AES_256_GCM_SHA384            ECDH 253   AESGCM      256      TLS_AES_256_GCM_SHA384
 x1303   TLS_CHACHA20_POLY1305_SHA256      ECDH 253   ChaCha20    256      TLS_CHACHA20_POLY1305_SHA256
 x1301   TLS_AES_128_GCM_SHA256            ECDH 253   AESGCM      128      TLS_AES_128_GCM_SHA256
```

---

## 4. Correção e Reteste (`testssl.sh` Depois e `openssl s_client`)

### 4.1. Comandos de Correção e Reteste

```bash
# 1. Restaurar servidor/nginx.conf exatamente ao estado seguro de main e recriar Nginx
git checkout main -- servidor/nginx.conf
docker compose -f servidor/docker-compose.yml up -d --force-recreate nginx

# 2. Comprovar recusa de TLS 1.0, 1.1, 1.2 e curva P-256; aceitação apenas de TLS 1.3 + X25519
openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab -CAfile ca/root/public/ca.cert.pem -tls1 -cipher 'ALL:@SECLEVEL=0' </dev/null
openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab -CAfile ca/root/public/ca.cert.pem -tls1_1 -cipher 'ALL:@SECLEVEL=0' </dev/null
openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab -CAfile ca/root/public/ca.cert.pem -tls1_2 </dev/null
openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab -CAfile ca/root/public/ca.cert.pem -tls1_3 -groups P-256 </dev/null
openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab -CAfile ca/root/public/ca.cert.pem -tls1_3 -groups X25519 </dev/null

# 3. Reteste testssl.sh DEPOIS da correção
NGINX_IP=$(docker inspect -f '{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' cartorio-norte-nginx)
docker run --rm --network servidor_default \
  --add-host "docs.cartorio-norte.lab:${NGINX_IP}" \
  -v "$PWD/ca/root/public/ca.cert.pem:/ca.pem:ro" \
  drwetter/testssl.sh:3.2 --color 0 --quiet --add-ca /ca.pem \
  --protocols --cipher-per-proto --beast --lucky13 --server-defaults \
  https://docs.cartorio-norte.lab:443

# 4. Sanity check das rotas HTTP/mTLS
curl -sS -o /dev/null -w "ROOT_HTTP=%{http_code}\n" --cacert ca/root/public/ca.cert.pem https://docs.cartorio-norte.lab/
curl -sS -o /dev/null -w "ADMIN_NO_CERT_HTTP=%{http_code}\n" --cacert ca/root/public/ca.cert.pem https://docs.cartorio-norte.lab/admin
curl -sS -o /dev/null -w "ADMIN_MTLS_1008_HTTP=%{http_code}\n" --cacert ca/root/public/ca.cert.pem --cert ca/intermediate/public/admin.cert.pem --key ca/client/private/admin.key.pem https://docs.cartorio-norte.lab/admin
```

### 4.2. Evidência — `openssl s_client`, `curl` e `testssl.sh` DEPOIS da Correção

```text
=== openssl s_client DEPOIS ===
-tls1   (-cipher ALL:@SECLEVEL=0) -> tlsv1 alert protocol version (SSL alert number 70) | Cipher is (NONE)
-tls1_1 (-cipher ALL:@SECLEVEL=0) -> tlsv1 alert protocol version (SSL alert number 70) | Cipher is (NONE)
-tls1_2                           -> tlsv1 alert protocol version (SSL alert number 70) | Cipher is (NONE)
-tls1_3 -groups P-256             -> ssl/tls alert handshake failure (SSL alert number 40) | Cipher is (NONE)
-tls1_3 -groups X25519            -> New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384 | Verify return code: 0 (ok)

=== SANITY CURL ===
ROOT_HTTP=200
ADMIN_NO_CERT_HTTP=403
ADMIN_MTLS_1008_HTTP=200

=== testssl.sh DEPOIS (03:02:25 GMT) ===
 docs.cartorio-norte.lab:443 appeared to support TLS 1.3 ONLY.

 SSLv2      not offered (OK)
 SSLv3      not offered (OK)
 TLS 1      not offered
 TLS 1.1    not offered
 TLS 1.2    not offered
 TLS 1.3    offered (OK): final

 Signature Algorithm          ECDSA with SHA256
 Server key size              EC 256 bits (curve P-256)
 subjectAltName (SAN)         docs.cartorio-norte.lab
                              docs-int.cartorio-norte.lab FD00:0:0:0:0:0:0:20
 Trust (hostname)             Ok via SAN and CN (same w/o SNI)
 Chain of trust               Ok
 Certificate Revocation List  http://docs-int.cartorio-norte.lab:8080/intermediate.crl

 BEAST (CVE-2011-3389)                     not vulnerable (OK), no SSL3 or TLS1
 LUCKY13 (CVE-2013-0169), experimental     not vulnerable (OK)

TLSv1.3
 x1302   TLS_AES_256_GCM_SHA384            ECDH 253   AESGCM      256      TLS_AES_256_GCM_SHA384
 x1303   TLS_CHACHA20_POLY1305_SHA256      ECDH 253   ChaCha20    256      TLS_CHACHA20_POLY1305_SHA256
 x1301   TLS_AES_128_GCM_SHA256            ECDH 253   AESGCM      128      TLS_AES_128_GCM_SHA256
```

### 4.3. Quadro Comparativo (`testssl.sh`: Antes × Durante × Depois)

| Item Auditado | Antes (Baseline) | Durante a Falha 4 | Depois (Correção) |
| :--- | :---: | :---: | :---: |
| **TLS 1.0** | `not offered` | **`offered (deprecated)`** (CBC/SHA-1) | `not offered` |
| **TLS 1.1** | `not offered` | **`offered (deprecated)`** (CBC/SHA-1) | `not offered` |
| **TLS 1.2** | `not offered` | **`offered`** (4 suítes CBC) | `not offered` |
| **TLS 1.3 (3 suítes AEAD Ficha 04)** | `offered (OK)` | `offered (OK)` | `offered (OK)` |
| **Curvas ECDH** | Somente `X25519` (`253 bits`) | `X25519` + `P-256` (`256 bits`) | Somente `X25519` (`253 bits`) |
| **BEAST (CVE-2011-3389)** | `not vulnerable (OK)` | **`VULNERABLE`** (TLS 1.0 CBC) | `not vulnerable (OK)` |
| **LUCKY13 (CVE-2013-0169)** | `not vulnerable (OK)` | **`potentially VULNERABLE`** (CBC) | `not vulnerable (OK)` |
| **`openssl s_client -tls1/-tls1_1/-tls1_2`** | Recusado (`alert 70`) | **Aceito (`Verify: 0`)** | Recusado (`alert 70`) |

---

## 5. Conclusão Técnica

A hipótese inicial foi integralmente confirmada:

1. **Impacto real de protocolos legados e cifras CBC:** Habilitar temporariamente TLS 1.0, TLS 1.1 e TLS 1.2 com suítes CBC (`ECDHE-ECDSA-AES{128,256}-SHA*`) expôs o servidor imediatamente a protocolos obsoletos (RFC 8996) e a superfícies clássicas de ataques de padding/IV em modo CBC (**BEAST / CVE-2011-3389** e **LUCKY13 / CVE-2013-0169**), detectados de forma objetiva pelo `testssl.sh` e confirmados via handshakes reais no `openssl s_client`.
2. **Por que o TLS 1.3 exclusivo da Ficha 04 elimina essa classe de falha por projeto:** O TLS 1.3 (RFC 8446) remove completamente modos CBC e construção *MAC-then-Encrypt*, restringindo a negociação exclusivamente a cifras **AEAD** (`AES-GCM` e `ChaCha20-Poly1305`) com *Forward Secrecy* obrigatória (`X25519`).
3. **Retorno integral ao estado seguro:** Após restaurar `servidor/nginx.conf` de `main` e recriar o contêiner Nginx, o `testssl.sh` voltou a confirmar **TLS 1.3 exclusivo**, zero desvios da Ficha 04, zero vulnerabilidades CBC e recusa de TLS 1.0, 1.1, 1.2 e curva `P-256`, mantendo `/` (`200`), `/admin` sem certificado (`403`) e `/admin` com mTLS `serial=1008` (`200`) operacionais.


