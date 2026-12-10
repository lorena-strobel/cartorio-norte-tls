"""Falha Controlada 5 — Hashes MD5 e SHA-256 sem sal vs. Argon2id (Ficha 04).

Objetivo:
1. Criar uma base sintética com 5 usuários (2 deles com a MESMA senha) em 3 esquemas:
   - MD5 sem sal (vulnerável)
   - SHA-256 sem sal (vulnerável)
   - Argon2id calibrado da Ficha 04: m=512 MiB (524288 KiB), t=2, p=2, salt=16 B (seguro)
2. Executar um script próprio de ataque de dicionário medindo tentativas/segundo em cada esquema.
3. Comparar a velocidade do ataque e o tempo estimado para dicionários de 50 mil e 1 milhão de senhas.
"""

import hashlib
import time

from argon2 import PasswordHasher, Type
from argon2.exceptions import VerifyMismatchError

# Parâmetros Argon2id da Etapa 6 (Ficha 04: ~400 ms, máx. 512 MiB, 2 threads)
ARGON2_MEMORY_KIB = 512 * 1024  # 524288 KiB
ARGON2_TIME_COST = 2
ARGON2_PARALLELISM = 2

ph = PasswordHasher(
    time_cost=ARGON2_TIME_COST,
    memory_cost=ARGON2_MEMORY_KIB,
    parallelism=ARGON2_PARALLELISM,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

# 1. Base sintética
USUARIOS_SINTETICOS = [
    ("escrevente1", "cartorio2026"),
    ("escrevente2", "cartorio2026"),
    ("estagiario1", "12345678"),
    ("auditor1", "seguranca99"),
    ("tabeliao1", "ifmt2026!"),
]

TAMANHO_DICIONARIO_RAPIDO = 50_000
AMOSTRA_ARGON2 = 10  # 10 tentativas reais (~4 s) para medir tentativas/s sem travar horas


def gerar_dicionario(total: int) -> list[str]:
    """Gera um dicionário sintético com 'total' palavras candidatas."""
    palavras = [f"senha_teste_{i:05d}" for i in range(total - 5)]
    # Insere as senhas sintéticas em posições diferentes do dicionário
    palavras.insert(12_000, "12345678")
    palavras.insert(25_000, "cartorio2026")
    palavras.insert(37_000, "seguranca99")
    palavras.insert(48_000, "ifmt2026!")
    palavras.append("ultima_palavra")
    return palavras


def formatar_duracao(segundos: float) -> str:
    if segundos < 1:
        return f"{segundos * 1000:.1f} ms"
    if segundos < 60:
        return f"{segundos:.2f} s"
    if segundos < 3600:
        return f"{segundos / 60:.1f} min"
    if segundos < 86400:
        return f"{segundos / 3600:.1f} horas"
    return f"{segundos / 86400:.1f} dias"


def atacar_hash_rapido(nome: str, func_hash, base_hashes: dict[str, str], dicionario: list[str]) -> dict:
    """Executa ataque de dicionário contra uma base sem sal (lookup em conjunto O(1))."""
    hashes_alvo = set(base_hashes.values())
    quebrados: dict[str, str] = {}

    inicio = time.perf_counter()
    for candidato in dicionario:
        digest = func_hash(candidato.encode("utf-8")).hexdigest()
        if digest in hashes_alvo:
            quebrados[digest] = candidato
    duracao = time.perf_counter() - inicio

    tentativas = len(dicionario)
    taxa = tentativas / duracao
    contas_quebradas = sum(1 for h in base_hashes.values() if h in quebrados)

    return {
        "esquema": nome,
        "sal": "Não",
        "colisao_mesma_senha": base_hashes["escrevente1"] == base_hashes["escrevente2"],
        "tentativas": tentativas,
        "duracao_s": duracao,
        "tentativas_por_s": taxa,
        "contas_quebradas": f"{contas_quebradas}/{len(base_hashes)}",
    }


def atacar_argon2id(base_argon2: dict[str, str], amostra: list[str]) -> dict:
    """Mede tentativas/s reais no Argon2id (1 alvo, amostra controlada)."""
    alvo_hash = base_argon2["escrevente1"]
    encontrada = False

    inicio = time.perf_counter()
    for candidato in amostra:
        try:
            if ph.verify(alvo_hash, candidato):
                encontrada = True
        except VerifyMismatchError:
            pass
    duracao = time.perf_counter() - inicio

    tentativas = len(amostra)
    taxa = tentativas / duracao

    return {
        "esquema": "Argon2id (512 MiB, t=2, p=2)",
        "sal": "Sim (16 B)",
        "colisao_mesma_senha": base_argon2["escrevente1"] == base_argon2["escrevente2"],
        "tentativas": tentativas,
        "duracao_s": duracao,
        "tentativas_por_s": taxa,
        "contas_quebradas": f"{1 if encontrada else 0}/{len(base_argon2)} (amostra de {tentativas})",
    }


def main() -> None:
    print("=== 1. Gerando base sintética nos 3 esquemas ===")
    base_md5 = {u: hashlib.md5(p.encode("utf-8")).hexdigest() for u, p in USUARIOS_SINTETICOS}
    base_sha256 = {u: hashlib.sha256(p.encode("utf-8")).hexdigest() for u, p in USUARIOS_SINTETICOS}
    base_argon2 = {u: ph.hash(p) for u, p in USUARIOS_SINTETICOS}

    print("\n--- Comparação de mesma senha (escrevente1 vs escrevente2) ---")
    print(f"MD5 (sem sal)     -> iguais? {base_md5['escrevente1'] == base_md5['escrevente2']}")
    print(f"  escrevente1: {base_md5['escrevente1']}")
    print(f"  escrevente2: {base_md5['escrevente2']}")
    print(f"SHA-256 (sem sal) -> iguais? {base_sha256['escrevente1'] == base_sha256['escrevente2']}")
    print(f"  escrevente1: {base_sha256['escrevente1']}")
    print(f"  escrevente2: {base_sha256['escrevente2']}")
    print(f"Argon2id (c/ sal) -> iguais? {base_argon2['escrevente1'] == base_argon2['escrevente2']}")
    print(f"  escrevente1: {base_argon2['escrevente1']}")
    print(f"  escrevente2: {base_argon2['escrevente2']}")

    print(f"\n=== 2. Executando ataque de dicionário ({TAMANHO_DICIONARIO_RAPIDO:,} candidatos em MD5/SHA-256; {AMOSTRA_ARGON2} no Argon2id) ===")
    dicionario = gerar_dicionario(TAMANHO_DICIONARIO_RAPIDO)
    amostra_argon2 = dicionario[:AMOSTRA_ARGON2]

    res_md5 = atacar_hash_rapido("MD5 (sem sal)", hashlib.md5, base_md5, dicionario)
    res_sha = atacar_hash_rapido("SHA-256 (sem sal)", hashlib.sha256, base_sha256, dicionario)
    res_arg = atacar_argon2id(base_argon2, amostra_argon2)

    resultados = [res_md5, res_sha, res_arg]

    print("\n| Esquema | Sal | Mesma senha = mesmo hash? | Tentativas medidas | Tempo medido | Tentativas/s | Quebradas | Est. 50.000 senhas | Est. 1.000.000 senhas |")
    print("| :--- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |")
    for r in resultados:
        t_50k = formatar_duracao(50_000 / r["tentativas_por_s"])
        t_1m = formatar_duracao(1_000_000 / r["tentativas_por_s"])
        colisao = "Sim (VULNERÁVEL)" if r["colisao_mesma_senha"] else "Não (SEGURO)"
        print(
            f"| {r['esquema']} | {r['sal']} | {colisao} | {r['tentativas']:,} | "
            f"{r['duracao_s']:.4f} s | **{r['tentativas_por_s']:,.1f}** | "
            f"{r['contas_quebradas']} | {t_50k} | {t_1m} |"
        )

    fator_md5 = res_md5["tentativas_por_s"] / res_arg["tentativas_por_s"]
    fator_sha = res_sha["tentativas_por_s"] / res_arg["tentativas_por_s"]
    print("\n=== 3. Fator de desaceleração do Argon2id (Ficha 04) ===")
    print(f"MD5 é ~{fator_md5:,.0f}x mais rápido para o atacante do que o Argon2id calibrado.")
    print(f"SHA-256 é ~{fator_sha:,.0f}x mais rápido para o atacante do que o Argon2id calibrado.")


if __name__ == "__main__":
    main()
