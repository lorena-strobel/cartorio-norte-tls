"""Script de calibração Argon2id — Etapa 6 (Ficha 04).

Ficha 04:
- Meta de tempo: ~400 ms
- Memória máxima: 512 MiB (524288 KiB)
- Paralelismo: 2 threads
"""

import importlib.metadata
import os
import platform
import statistics
import time

from argon2 import PasswordHasher, Type

META_MS = 400.0
REPETICOES = 3
SENHA_TESTE = "SenhaSintetica!Cartorio2026"

# 24 combinações (memoria_mib, iteracoes_t, threads_p) dentro dos limites da Ficha 04
COMBINACOES = [
    # Combinações com p=2 (exigido pela Ficha 04)
    (64, 4, 2),
    (64, 6, 2),
    (64, 8, 2),
    (64, 10, 2),
    (128, 2, 2),
    (128, 3, 2),
    (128, 4, 2),
    (128, 5, 2),
    (128, 6, 2),
    (192, 2, 2),
    (192, 3, 2),
    (192, 4, 2),
    (256, 2, 2),
    (256, 3, 2),
    (256, 4, 2),
    (384, 2, 2),
    (384, 3, 2),
    (512, 1, 2),
    (512, 2, 2),
    (512, 3, 2),
    # Comparativos com p=1 (para observar o efeito do paralelismo)
    (128, 3, 1),
    (256, 2, 1),
    (256, 3, 1),
    (512, 1, 1),
]


def main() -> None:
    print("=== Ambiente e Hardware ===")
    print(f"Sistema: {platform.platform()}")
    print(f"CPU: {platform.processor()} ({os.cpu_count()} CPUs lógicas)")
    print(f"Python: {platform.python_version()}")
    print(f"argon2-cffi: {importlib.metadata.version('argon2-cffi')}")
    print(f"Meta Ficha 04: ~{META_MS:.0f} ms | memória máx.: 512 MiB | threads: 2\n")

    print("| # | m (MiB) | m (KiB) | t | p | Média (ms) | Desvio da meta (ms) |")
    print("| :-: | :-: | :-: | :-: | :-: | :-: | :-: |")

    melhor = None

    for i, (m_mib, t, p) in enumerate(COMBINACOES, start=1):
        m_kib = m_mib * 1024  # argon2-cffi recebe memory_cost em KiB

        ph = PasswordHasher(
            time_cost=t,
            memory_cost=m_kib,
            parallelism=p,
            hash_len=32,
            salt_len=16,
            type=Type.ID,  # Argon2id
        )

        tempos_ms = []
        for _ in range(REPETICOES):
            inicio = time.perf_counter()
            ph.hash(SENHA_TESTE)
            tempos_ms.append((time.perf_counter() - inicio) * 1000.0)

        media_ms = statistics.mean(tempos_ms)
        desvio_ms = abs(media_ms - META_MS)

        print(f"| {i} | {m_mib} | {m_kib} | {t} | {p} | {media_ms:.1f} | {desvio_ms:.1f} |")

        # Escolhe a combinação com p=2 mais próxima de 400 ms
        if p == 2 and (melhor is None or desvio_ms < melhor["desvio_ms"]):
            melhor = {
                "m_mib": m_mib,
                "m_kib": m_kib,
                "t": t,
                "p": p,
                "media_ms": media_ms,
                "desvio_ms": desvio_ms,
            }

    print("\n=== Combinação escolhida (p=2, m <= 512 MiB, mais próxima de 400 ms) ===")
    print(
        f"m = {melhor['m_mib']} MiB ({melhor['m_kib']} KiB) | "
        f"t = {melhor['t']} | p = {melhor['p']} -> "
        f"média = {melhor['media_ms']:.1f} ms (desvio = {melhor['desvio_ms']:.1f} ms)"
    )


if __name__ == "__main__":
    main()
