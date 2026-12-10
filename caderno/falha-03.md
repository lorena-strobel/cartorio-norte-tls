# Caderno de Laboratório - Falha 03: Certificado de Cliente Revogado

## 1. Identificação

- **Falha:** 03 — Certificado de cliente revogado (mTLS + CRL em `/admin`)
- **Data:** 09/12/2026
- **Horário:** 22:24
- **Autor:** Mateus de Souza Arruda (Pessoa A — Trilha A)
- **Disciplina:** Segurança de Sistemas de Computação (IFMT)
- **Professor:** Ruy de Oliveira
- **Ficha Designada:** **Ficha 04** (`docs.cartorio-norte.lab`)
- **Base Estável de Origem:** `main` (`d614b62`, pós `v1.0-parte1`, Falhas 1, 2 e 5)

---

## 2. Hipótese (escrita antes da execução)

Ao revogar o certificado de cliente do administrador (`CN=admin.docs.cartorio-norte.lab`, `serial=1003`) na CA Intermediária (`keyCompromise`), emitir uma nova CRL e recarregar o Nginx:

1. **Baseline (antes da revogação):** O acesso a `https://docs.cartorio-norte.lab/admin` apresentando `admin.cert.pem` (`serial=1003`) e `admin.key.pem` deve responder **`HTTP 200 OK`** com o JSON autenticado pelo FastAPI (`"mtls_verify": "SUCCESS"`).
2. **Janela de latência antes da atualização/recarga da CRL:** Logo após `openssl ca -revoke` marcar o `serial=1003` como `R` em `ca/intermediate/index.txt` — mas **antes** de gerar a nova CRL, atualizar `ca-bundle.crl.pem` e executar `nginx -s reload` —, o Nginx deve **continuar aceitando** o certificado revogado em `/admin` (`HTTP 200 OK`), porque a diretiva `ssl_crl` mantém a lista antiga em memória até o recarregamento.
3. **Rejeição após nova CRL e `nginx -s reload`:** Ao gerar a nova CRL (`CRL Number: 4098`), publicar o arquivo DER na porta `:8080`, sobrescrever `ca-bundle.crl.pem` *in-place* (preservando o *inode* no bind-mount Docker) e recarregar o Nginx:
   - O Nginx deve rejeitar imediatamente qualquer requisição com `serial=1003` em `/admin` com **`HTTP 400 Bad Request`** (`400 The SSL certificate error`, registrando `client SSL certificate verify error: (23:certificate revoked)` no log do Nginx), tanto no `curl` quanto no **Firefox** (com o `admin.p12` antigo importado).
   - O tempo entre o fim da revogação (`T_revoke`) e a primeira rejeição (`T_reject`) refletirá o fluxo operacional (geração da CRL + atualização do bundle + `reload`), enquanto o intervalo entre `nginx -s reload` (`T_reload`) e `T_reject` deverá ficar na casa de dezenas a centenas de milissegundos.
   - `openssl crl -text` (local e via `http://docs-int.cartorio-norte.lab:8080/intermediate.crl`) deverá listar `Serial Number: 1003` com motivo `Key Compromise`, `openssl verify -crl_check_all` deverá falhar com `error 23`, e a rota pública `/` (sem certificado de cliente) deverá seguir respondendo **`HTTP 200 OK`**.
4. **Correção e Reteste (RFC 5280 realista):** Mantendo o `serial=1003` permanentemente revogado na CRL e emitindo um **novo certificado de cliente** (`serial=1008`, ECDSA P-256, 14 dias, `clientAuth`, CDP e novo `admin.p12`), o certificado antigo (`1003`) deverá continuar rejeitado (`HTTP 400` / `error 23`), enquanto o novo (`1008`) deverá voltar a autenticar `/admin` com **`HTTP 200 OK`** no `curl` e no Firefox.
