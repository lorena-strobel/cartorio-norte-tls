# Caderno de Laboratório - Falha 06: Nonce Reutilizado no AEAD (AES-256-GCM)

## 1. Identificação

- **Falha:** 06 — Nonce reutilizado no AEAD (`AES-256-GCM`)
- **Data:** 09/12/2026
- **Horário:** 22:25–22:35
- **Autora:** Lorena Strobel Campos (Pessoa B — Trilha B)
- **Disciplina:** Segurança de Sistemas de Computação (IFMT)
- **Professor:** Ruy de Oliveira
- **Ficha Designada:** **Ficha 04** (`docs.cartorio-norte.lab`)
- **Base estável de partida:** Tag `v1.0-parte1` (`main` @ `d614b62`)

---

## 2. Hipótese (escrita antes da execução)

O algoritmo AEAD **AES-256-GCM** utiliza internamente o modo contador (**AES-CTR**) para cifrar os dados, combinando o texto claro com um fluxo de chave (*keystream*) derivado do par `(chave, nonce)` por meio de uma operação XOR (`C = P XOR S`). Portanto, ao fixar deliberadamente o mesmo nonce de 12 bytes para cifrar dois textos sintéticos conhecidos (`P1` e `P2`) com a mesma chave:

1. O *keystream* `S` será idêntico nas duas operações e se anulará ao aplicar XOR entre os dois textos cifrados (desconsiderando a tag GCM de 16 bytes): `C1 XOR C2 = (P1 XOR S) XOR (P2 XOR S) = P1 XOR P2`.
2. Conhecendo `P1`, `C1` e `C2`, será possível recuperar integralmente `P2` sem conhecer a chave criptográfica, computando `(C1 XOR C2) XOR P1`.
3. Ao corrigir a falha restaurando um nonce aleatório único (`os.urandom(12)`) a cada operação — e confirmando que o `app/main.py` oficial já gera DEK e nonce únicos em cada upload —, os *keystreams* divergirão completamente (`C1 XOR C2 != P1 XOR P2`) e a recuperação sem a chave falhará.

---

## 3. Injeção da Falha e Execução

Na branch isolada `falha-06` (criada a partir da `main` estável), foi criado o script `falhas/falha06_nonce_reuso.py`, que:
1. Fixa um nonce constante (`000000000000000000000000`) e cifra dois documentos sintéticos de 52 bytes (`P1` e `P2`) com a mesma chave AES-256-GCM;
2. Compara `C1 XOR C2` com `P1 XOR P2` e executa a recuperação de `P2` sem a chave via `(C1 XOR C2) XOR P1`;
3. Reexecuta a cifragem corrigida usando `os.urandom(12)` distinto por operação e retesta o ataque.

### 3.1. Comandos Executados

```bash
git checkout -b falha-06
source .venv/Scripts/activate
python falhas/falha06_nonce_reuso.py
```

---

## 4. Evidência (Falha Injetada — Nonce Fixo)

```text
=== 1. INJEÇÃO DA FALHA: Nonce FIXO reutilizado no AES-256-GCM ===
Nonce fixo (hex): 000000000000000000000000
P1 (texto claro): CERTIDAO-PUBLICA: Protocolo 2026-0001 Cartorio Norte
P2 (texto claro): ESCRITURA-SECRETA: Valor R$ 850.000,00 - CPF 000.000
C1 (hex):         3b76f1b29552841943792078b18e438e8608a91ef0c21ac030c3c48dd751ef5981cb3e8916663760e1854a5e02899f37af8e53bc
C2 (hex):         3d60e0b4954290042f04267fbe95459bfd12d93afeda1ad17ffd8f8ddd54ed419ccb3e951776542cb3b2756a4bd68f49eecc17e9
C1 XOR C2 (hex):  061611060010141d6c7d06070f1b06157b1a70240e1800114f3e4b000a0502181d00001c0110634c52373f34495f107e41424455
P1 XOR P2 (hex):  061611060010141d6c7d06070f1b06157b1a70240e1800114f3e4b000a0502181d00001c0110634c52373f34495f107e41424455
C1 XOR C2 == P1 XOR P2? True

--- Ataque de texto claro conhecido (SEM a chave DEK) ---
(C1 XOR C2) XOR P1 -> ESCRITURA-SECRETA: Valor R$ 850.000,00 - CPF 000.000
P2 recuperado integralmente sem a chave? True
```

*(Observação: além de quebrar a confidencialidade por cancelamento do keystream, o reuso de nonce no AES-GCM também compromete a integridade, pois permite ao atacante recuperar a subchave de autenticação GHASH — ataque conhecido como Forbidden Attack — e forjar tags válidas.)*

---

## 5. Correção e Reteste

A correção consiste em **nunca reutilizar o par `(chave, nonce)`**: gerar um nonce CSPRNG novo de 12 bytes (`os.urandom(12)`) a cada operação de cifragem e, na arquitetura de *Envelope Encryption* da aplicação oficial (`app/main.py`), gerar ainda uma **DEK exclusiva de 256 bits por arquivo**.

### 5.1. Comandos de Auditoria e Reteste

```bash
grep -nE "generate_key|urandom\(12\)" app/main.py
git status -s
```

### 5.2. Evidência do Reteste

Reteste com nonces aleatórios distintos (`os.urandom(12)`):
```text
=== 2. CORREÇÃO E RETESTE: Nonce ALEATÓRIO único por operação (os.urandom(12)) ===
Nonce 1 (hex):    442cc55d32eab95fc31fa9d8
Nonce 2 (hex):    de52e9ba230ac60df3eb4086
Nonces diferentes? True
C1 XOR C2 (hex):  c7d5ab76d27ebfb75afc25011228fc3cbad58003c6e11e1c30449b84d6cef6dc51766382ddc1b08273ecbdbf9842e1b8f9da7b42
P1 XOR P2 (hex):  061611060010141d6c7d06070f1b06157b1a70240e1800114f3e4b000a0502181d00001c0110634c52373f34495f107e41424455
C1 XOR C2 == P1 XOR P2? False
Tentativa de recuperar P2 sem chave (hex): 8490f9229b3afef877ac70435e61bf7d80f5d071a995717f5f28f4a4e4fec4ea7c4653b2ece1f3e30198d2cdf12dc1f696a80f27
P2 recuperado? False
```

Auditoria da aplicação oficial (`app/main.py`) e do Git:
```text
411:    dek = AESGCM.generate_key(bit_length=256)
414:    file_nonce = os.urandom(12)
423:    dek_nonce = os.urandom(12)
?? caderno/falha-06.md
?? falhas/falha06_nonce_reuso.py
```

---

## 6. Conclusão Técnica

A hipótese foi **integralmente confirmada**:

1. **Falha Injetada (`C1 XOR C2 == P1 XOR P2`):** Com nonce fixo (`000000000000000000000000`), o XOR dos dois textos cifrados coincidiu bit a bit com o XOR dos textos claros (`06161106...4455`), permitindo recuperar integralmente o documento secreto `P2` apenas conhecendo `P1`, `C1` e `C2`, sem acesso à chave DEK.
2. **Correção e Reteste Validados:** Com nonces aleatórios independentes (`442cc55d...` e `de52e9ba...`), `C1 XOR C2` deixou de coincidir com `P1 XOR P2` (`False`) e a tentativa de recuperação resultou em bytes pseudoaleatórios ilegíveis (`False`). A auditoria de `app/main.py` confirmou geração de DEK nova (`AESGCM.generate_key(bit_length=256)`) e nonces novos (`os.urandom(12)`) em todo upload.
3. **Critério de Verificação da Falha 6:** Atendido integralmente (*"XOR dos cifrados = XOR dos textos claros"* comprovado na falha e eliminado no reteste), deixando apenas a **Falha 7 (Cookie ou token desprotegido)** para concluir a Trilha B da Parte 2.
