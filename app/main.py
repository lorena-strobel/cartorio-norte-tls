"""Aplicação Web Mínima — Cartório Norte (Ficha 04).

Etapa 6: Cadastro e login usando Argon2id calibrado no hardware da equipe
(m = 512 MiB / 524288 KiB, t = 2, p = 2 -> ~400 ms).
"""

import os
import sqlite3
import time
from pathlib import Path

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import FastAPI, Header, HTTPException, status
from pydantic import BaseModel, Field

# --- 1. Configurações (calibradas no benchmark da Ficha 04) ---
DB_PATH = Path(os.getenv("DATABASE_PATH", "app/cartorio.db"))
ARGON2_MEMORY_KIB = int(os.getenv("ARGON2_MEMORY_KIB", str(512 * 1024)))  # 512 MiB = 524288 KiB
ARGON2_TIME_COST = int(os.getenv("ARGON2_TIME_COST", "2"))
ARGON2_PARALLELISM = int(os.getenv("ARGON2_PARALLELISM", "2"))

# Instância do Argon2id (gera salt aleatório de 16 bytes e salva m, t, p no hash PHC)
ph = PasswordHasher(
    time_cost=ARGON2_TIME_COST,
    memory_cost=ARGON2_MEMORY_KIB,
    parallelism=ARGON2_PARALLELISM,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

# Hash fictício usado quando o usuário não existe (evita revelar se a conta existe pelo tempo)
DUMMY_HASH = ph.hash("senha-ficticia-para-tempo-constante")


# --- 2. Banco de dados SQLite local ---
def conectar_banco() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def inicializar_banco() -> None:
    with conectar_banco() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
            """
        )
        conn.commit()


inicializar_banco()


# --- 3. Aplicação FastAPI ---
app = FastAPI(title="Cartório Norte — Portal de Documentos")


class Credenciais(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=128)


@app.get("/health")
def health() -> dict[str, object]:
    """Confere se a API está no ar e mostra os parâmetros Argon2id ativos."""
    return {
        "status": "ok",
        "dominio": "docs.cartorio-norte.lab",
        "argon2id": {
            "memory_mib": ARGON2_MEMORY_KIB // 1024,
            "memory_kib": ARGON2_MEMORY_KIB,
            "time_cost": ARGON2_TIME_COST,
            "parallelism": ARGON2_PARALLELISM,
        },
    }


@app.post("/register", status_code=status.HTTP_201_CREATED)
def register(dados: Credenciais) -> dict[str, object]:
    """Cadastra um usuário salvando apenas o hash Argon2id (com salt único e parâmetros)."""
    inicio = time.perf_counter()
    password_hash = ph.hash(dados.password)
    tempo_ms = round((time.perf_counter() - inicio) * 1000.0, 2)

    try:
        with conectar_banco() as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (dados.username, password_hash),
            )
            conn.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Usuário já cadastrado.",
        )

    return {
        "mensagem": "Usuário cadastrado com sucesso.",
        "username": dados.username,
        "tempo_hash_ms": tempo_ms,
    }


@app.post("/login")
def login(dados: Credenciais) -> dict[str, object]:
    """Autentica o usuário verificando a senha contra o hash Argon2id salvo no SQLite."""
    inicio = time.perf_counter()

    with conectar_banco() as conn:
        usuario = conn.execute(
            "SELECT username, password_hash FROM users WHERE username = ?",
            (dados.username,),
        ).fetchone()

    if usuario is None:
        # Executa uma verificação dummy para manter o tempo ~400 ms mesmo se o usuário não existir
        try:
            ph.verify(DUMMY_HASH, dados.password)
        except (VerifyMismatchError, InvalidHashError, VerificationError):
            pass
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Credenciais inválidas.",
        )

    try:
        ph.verify(usuario["password_hash"], dados.password)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Credenciais inválidas.",
        )

    tempo_ms = round((time.perf_counter() - inicio) * 1000.0, 2)
    return {
        "mensagem": "Login realizado com sucesso.",
        "username": usuario["username"],
        "tempo_login_ms": tempo_ms,
    }


@app.get("/admin")
def admin(
    x_client_verify: str | None = Header(default=None),
    x_client_dn: str | None = Header(default=None),
) -> dict[str, object]:
    """Rota reservada para a integração com mTLS no Nginx (Etapa 5)."""
    return {
        "area": "admin",
        "mtls_verify": x_client_verify or "nao-enviado",
        "mtls_client_dn": x_client_dn or "nao-enviado",
    }
