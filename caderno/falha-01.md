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

---

## 3. Cenário 1A — Certificado Expirado

### 3.1. Comandos Executados

```bash
# 1. Emissão de certificado já expirado (posterior ao NotBefore da Intermediária, já vencido na data atual)
openssl ca -config ca/intermediate/openssl.cnf \
  -extensions server_cert \
  -startdate 20261208210000Z -enddate 20261209210000Z \
  -notext -md sha256 \
  -in ca/server/csr/server.csr.pem \
  -out ca/intermediate/public/server-expired.cert.pem

cat ca/intermediate/public/server-expired.cert.pem ca/intermediate/public/intermediate.cert.pem \
  > ca/intermediate/public/server-expired.chain.pem
chmod 444 ca/intermediate/public/server-expired.cert.pem ca/intermediate/public/server-expired.chain.pem

# 2. Injeção no Nginx (volume em servidor/docker-compose.yml apontando para server-expired.chain.pem:ro)
docker compose -f servidor/docker-compose.yml up -d --force-recreate nginx

# 3. Inspeção e testes nos clientes CLI
openssl x509 -noout -serial -subject -dates -in ca/intermediate/public/server-expired.cert.pem
openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab -CAfile ca/root/public/ca.cert.pem -verify_hostname docs.cartorio-norte.lab </dev/null
curl -sS --cacert ca/root/public/ca.cert.pem https://docs.cartorio-norte.lab/
```

### 3.2. Evidências (3 clientes com mensagens distintas)

#### Inspeção do Certificado Injetado
```text
serial=1006
subject=C=BR, ST=MT, L=Cuiaba, O=Cartorio Norte, OU=Servidor Web, CN=docs.cartorio-norte.lab
notBefore=Dec  8 21:00:00 2026 GMT
notAfter=Dec  9 21:00:00 2026 GMT
```

#### `openssl s_client`
```text
verify error:num=10:certificate has expired
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Verify return code: 10 (certificate has expired)
```

#### `curl`
```text
curl: (60) SSL certificate OpenSSL verify result: certificate has expired (10)
More details here: https://curl.se/docs/sslcerts.html

curl failed to verify the legitimacy of the server and therefore could not
establish a secure connection to it.
```

#### Navegador (`Firefox` — `https://docs.cartorio-norte.lab/`)
```text
https://docs.cartorio-norte.lab/

Peer’s Certificate has expired.
```
- O Firefox bloqueou a página exibindo apenas os botões **"Avançado"** e **"Voltar (Recomendado)"**, sem oferecer opção de *"Aceitar o risco e continuar"* devido à proteção HSTS previamente registrada para o domínio.

![Página de erro do Firefox para certificado expirado](img/falha-01-cenario-1a-certificado-expirado.png)

---

## 4. Cenário 1B — Certificado com SAN Errado

### 4.1. Comandos Executados

```bash
# 1. Emissão de certificado válido por 60 dias com SAN divergente (perfil temporário server_cert_wrong_san)
openssl ca -config ca/intermediate/openssl.cnf \
  -extensions server_cert_wrong_san -days 60 -notext -md sha256 \
  -in ca/server/csr/server.csr.pem \
  -out ca/intermediate/public/server-wrong-san.cert.pem

cat ca/intermediate/public/server-wrong-san.cert.pem ca/intermediate/public/intermediate.cert.pem \
  > ca/intermediate/public/server-wrong-san.chain.pem
chmod 444 ca/intermediate/public/server-wrong-san.cert.pem ca/intermediate/public/server-wrong-san.chain.pem

# 2. Injeção no Nginx (volume em servidor/docker-compose.yml apontando para server-wrong-san.chain.pem:ro)
docker compose -f servidor/docker-compose.yml up -d --force-recreate nginx

# 3. Inspeção e testes nos clientes CLI
openssl x509 -noout -serial -subject -dates -ext subjectAltName -in ca/intermediate/public/server-wrong-san.cert.pem
openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab -CAfile ca/root/public/ca.cert.pem </dev/null
openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab -CAfile ca/root/public/ca.cert.pem -verify_hostname docs.cartorio-norte.lab </dev/null
curl -sS --cacert ca/root/public/ca.cert.pem https://docs.cartorio-norte.lab/
```

### 4.2. Evidências (3 clientes com mensagens distintas)

#### Inspeção do Certificado Injetado
```text
serial=1007
subject=C=BR, ST=MT, L=Cuiaba, O=Cartorio Norte, OU=Servidor Web, CN=docs.cartorio-norte.lab
notBefore=Dec 10 01:20:27 2026 GMT
notAfter=Feb  8 01:20:27 2027 GMT
X509v3 Subject Alternative Name: 
    DNS:outro-dominio.cartorio-norte.lab
```

#### `openssl s_client` (sem vs. com `-verify_hostname`)
```text
# SEM -verify_hostname (valida apenas cadeia e datas, não checa SAN por padrão):
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Verify return code: 0 (ok)

# COM -verify_hostname docs.cartorio-norte.lab:
verify error:num=62:hostname mismatch
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Verify return code: 62 (hostname mismatch)
```

#### `curl`
```text
curl: (60) SSL: no alternative certificate subject name matches target hostname 'docs.cartorio-norte.lab'
More details here: https://curl.se/docs/sslcerts.html

curl failed to verify the legitimacy of the server and therefore could not
establish a secure connection to it.
```

#### Navegador (`Firefox` — `https://docs.cartorio-norte.lab/`)
```text
SSL_ERROR_BAD_CERT_DOMAIN

https://docs.cartorio-norte.lab/

Unable to communicate securely with peer: requested domain name does not match the server’s certificate.
```
- Mesmo com `CN=docs.cartorio-norte.lab`, o Firefox ignorou o `CN` em favor da extensão `SAN` (RFC 6125) e manteve o bloqueio sem botão de *"Aceitar o risco e continuar"* devido ao HSTS.

---

## 5. Correção e Reteste

### 5.1. Comandos de Correção e Reteste

```bash
# 1. Restaurar configuração segura de v1.0-parte1 e remover certificados defeituosos temporários
git checkout v1.0-parte1 -- servidor/docker-compose.yml ca/intermediate/openssl.cnf
rm -f ca/intermediate/public/server-expired.{cert,chain}.pem ca/intermediate/public/server-wrong-san.{cert,chain}.pem
docker compose -f servidor/docker-compose.yml up -d --force-recreate nginx

# 2. Reteste nos 3 clientes (s_client, curl e Firefox)
openssl s_client -connect 127.0.0.1:443 -servername docs.cartorio-norte.lab -CAfile ca/root/public/ca.cert.pem -verify_hostname docs.cartorio-norte.lab -tls1_3 -groups X25519 </dev/null
curl -sS -i --cacert ca/root/public/ca.cert.pem https://docs.cartorio-norte.lab/health
curl -sS -i --cacert ca/root/public/ca.cert.pem --cert ca/intermediate/public/admin.cert.pem --key ca/client/private/admin.key.pem https://docs.cartorio-norte.lab/admin
```

### 5.2. Evidência do Reteste

```text
=== openssl s_client ===
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Verify return code: 0 (ok)

=== curl /health ===
HTTP/1.1 200 OK
Strict-Transport-Security: max-age=31536000
{"status":"ok","dominio":"docs.cartorio-norte.lab","argon2id":{"memory_mib":512,"memory_kib":524288,"time_cost":2,"parallelism":2},"sessao":{"cookie_name":"session_token","cookie_secure":true,"samesite":"lax","ttl_seconds":3600,"hmac_configurado":true},"armazenamento":{"algoritmo":"AES-256-GCM (Envelope Encryption)","storage_dir":"/srv/app/storage","kek_configurada":true}}

=== curl /admin (mTLS) ===
HTTP/1.1 200 OK
{"area":"admin","mtls_verify":"SUCCESS","mtls_client_cert_dn":"CN=admin.docs.cartorio-norte.lab,OU=Administracao,O=Cartorio Norte,L=Cuiaba,ST=MT,C=BR"}
```

- **Firefox (`https://docs.cartorio-norte.lab/`):** cadeado válido restaurado sem nenhum alerta de segurança, exibindo normalmente o JSON operacional do portal.

---

## 6. Comparativo das Mensagens de Erro nos 3 Clientes

| Cliente | Cenário 1A — Certificado Expirado (`serial=1006`) | Cenário 1B — SAN Errado (`serial=1007`, `CN` igual / `SAN` divergente) | Comportamento |
| :--- | :--- | :--- | :--- |
| **`openssl s_client`** | `Verify return code: 10 (certificate has expired)` | Sem `-verify_hostname`: `0 (ok)`<br>Com `-verify_hostname`: `62 (hostname mismatch)` | Ferramenta de diagnóstico: conclui o handshake mesmo com erro para inspeção e só valida hostname se `-verify_hostname` for passado. |
| **`curl`** | `curl: (60) SSL certificate OpenSSL verify result: certificate has expired (10)` | `curl: (60) SSL: no alternative certificate subject name matches target hostname 'docs.cartorio-norte.lab'` | Cliente HTTP estrito: aborta a conexão imediatamente em ambos os casos (código de saída `60`). |
| **`Firefox`** | `Peer’s Certificate has expired.` | `SSL_ERROR_BAD_CERT_DOMAIN` (`requested domain name does not match the server’s certificate.`) | Navegador com HSTS: bloqueia o carregamento e **oculta o botão de aceitar o risco** (*hard fail*). |

---

## 7. Conclusão Técnica

A hipótese inicial foi integralmente confirmada:
1. **Expiração (RFC 5280):** Mesmo sendo assinado pela CA Intermediária confiável e contendo os SANs corretos, o certificado vencido (`notAfter=Dec 9 21:00:00 2026 GMT`) foi rejeitado pelos 3 clientes (`code 10` no OpenSSL/`curl` e `Peer’s Certificate has expired.` no Firefox), limitando a janela útil de certificados comprometidos ou órfãos.
2. **Prevalência do SAN sobre o CN (RFC 6125) e Armadilha do `s_client`:** No Cenário 1B, o certificado tinha validade de 60 dias e `CN=docs.cartorio-norte.lab`, mas `SAN=DNS:outro-dominio.cartorio-norte.lab`. Tanto `curl` quanto Firefox e `s_client -verify_hostname` ignoraram o `CN` e rejeitaram a conexão; já o `s_client` sem `-verify_hostname` retornou `0 (ok)`, ilustrando por que bibliotecas e scripts que usam OpenSSL precisam ativar explicitamente verificação de hostname.
3. **Defesa em profundidade com HSTS:** Como o Nginx publica `Strict-Transport-Security: max-age=31536000`, o Firefox impediu qualquer contorno manual (*bypass*) nos dois cenários defeituosos.
4. **Retorno ao estado seguro:** Após a correção, todos os clientes voltaram a validar a cadeia oficial (`Verify return code: 0 (ok)`, `200 OK` em `/health` e `/admin`, cadeado válido no Firefox) e `git diff v1.0-parte1..HEAD` mantém somente `caderno/falha-01.md` alterado.



