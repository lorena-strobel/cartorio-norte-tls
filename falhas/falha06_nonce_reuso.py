"""Falha Controlada 6 — Nonce reutilizado no AEAD (AES-256-GCM).

Por que o reuso de nonce no AES-GCM destrói a confidencialidade?
Internamente, o AES-GCM cifra os dados em modo contador (CTR):
    C1 = P1 XOR Keystream(K, Nonce)
    C2 = P2 XOR Keystream(K, Nonce)

Se a mesma chave K e o mesmo Nonce forem reutilizados, o Keystream é idêntico e se cancela no XOR:
    C1 XOR C2 = (P1 XOR S) XOR (P2 XOR S) = P1 XOR P2

Consequência prática (sem saber a chave K):
    Se o atacante conhece P1, recupera P2 inteiro fazendo: P2 = (C1 XOR C2) XOR P1
"""

import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Dois textos sintéticos conhecidos de mesmo tamanho (52 bytes)
P1 = b"CERTIDAO-PUBLICA: Protocolo 2026-0001 Cartorio Norte"
P2 = b"ESCRITURA-SECRETA: Valor R$ 850.000,00 - CPF 000.000"
assert len(P1) == len(P2)


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """Calcula o XOR byte a byte entre duas sequências de mesmo tamanho."""
    return bytes(x ^ y for x, y in zip(a, b))


def main() -> None:
    dek = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(dek)

    print("=== 1. INJEÇÃO DA FALHA: Nonce FIXO reutilizado no AES-256-GCM ===")
    nonce_fixo = b"\x00" * 12  # FALHA CONTROLADA: nonce constante reutilizado!

    # AESGCM.encrypt retorna ciphertext || tag (últimos 16 bytes são a tag de autenticação)
    ct1_com_tag = aesgcm.encrypt(nonce_fixo, P1, None)
    ct2_com_tag = aesgcm.encrypt(nonce_fixo, P2, None)
    c1, c2 = ct1_com_tag[:-16], ct2_com_tag[:-16]

    xor_cifrados = xor_bytes(c1, c2)
    xor_claros = xor_bytes(P1, P2)

    print(f"Nonce fixo (hex): {nonce_fixo.hex()}")
    print(f"P1 (texto claro): {P1.decode('utf-8')}")
    print(f"P2 (texto claro): {P2.decode('utf-8')}")
    print(f"C1 (hex):         {c1.hex()}")
    print(f"C2 (hex):         {c2.hex()}")
    print(f"C1 XOR C2 (hex):  {xor_cifrados.hex()}")
    print(f"P1 XOR P2 (hex):  {xor_claros.hex()}")
    print(f"C1 XOR C2 == P1 XOR P2? {xor_cifrados == xor_claros}")

    # Ataque prático: recuperar P2 sem conhecer a chave DEK, sabendo apenas C1, C2 e P1
    p2_recuperado = xor_bytes(xor_cifrados, P1)
    print("\n--- Ataque de texto claro conhecido (SEM a chave DEK) ---")
    print(f"(C1 XOR C2) XOR P1 -> {p2_recuperado.decode('utf-8')}")
    print(f"P2 recuperado integralmente sem a chave? {p2_recuperado == P2}")

    print("\n=== 2. CORREÇÃO E RETESTE: Nonce ALEATÓRIO único por operação (os.urandom(12)) ===")
    nonce1 = os.urandom(12)
    nonce2 = os.urandom(12)

    ct1_ok = aesgcm.encrypt(nonce1, P1, None)
    ct2_ok = aesgcm.encrypt(nonce2, P2, None)
    c1_ok, c2_ok = ct1_ok[:-16], ct2_ok[:-16]

    xor_cifrados_ok = xor_bytes(c1_ok, c2_ok)
    tentativa_ataque = xor_bytes(xor_cifrados_ok, P1)

    print(f"Nonce 1 (hex):    {nonce1.hex()}")
    print(f"Nonce 2 (hex):    {nonce2.hex()}")
    print(f"Nonces diferentes? {nonce1 != nonce2}")
    print(f"C1 XOR C2 (hex):  {xor_cifrados_ok.hex()}")
    print(f"P1 XOR P2 (hex):  {xor_claros.hex()}")
    print(f"C1 XOR C2 == P1 XOR P2? {xor_cifrados_ok == xor_claros}")
    print(f"Tentativa de recuperar P2 sem chave (hex): {tentativa_ataque.hex()}")
    print(f"P2 recuperado? {tentativa_ataque == P2}")


if __name__ == "__main__":
    main()
