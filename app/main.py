"""Aplicação Web Mínima — Cartório Norte (Ficha 04).

Etapa 6: Cadastro e login usando Argon2id calibrado no hardware da equipe
         (m = 512 MiB / 524288 KiB, t = 2, p = 2 -> ~400 ms).
Etapa 7: Sessão segura em cookie (Secure, HttpOnly, SameSite, expiração)
         com token (usuário + expiração) assinado via HMAC-SHA-256 e
         verificado em tempo constante com hmac.compare_digest.
"""

import base64
import hashlib
import hmac
import json
import os
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import Cookie, FastAPI, Header, HTTPException, Response, status
from pydantic import BaseModel, Field

# --- 1. Configurações (Ficha 04 + Contrato INTEGRACAO.md) ---
DB_PATH = Path(os.getenv("DATABASE_PATH", "app/cartorio.db"))
ARGON2_MEMORY_KIB = int(os.getenv("ARGON2_MEMORY_KIB", str(512 * 1024)))  # 512 MiB = 524288 KiB
ARGON2_TIME_COST = int(os.getenv("ARGON2_TIME_COST", "2"))
ARGON2_PARALLELISM = int(os.getenv("ARGON2_PARALLELISM", "2"))

# Configurações da sessão (Etapa 7 — chave HMAC vem APENAS de variável de ambiente)
SESSION_COOKIE_NAME = "session_token"
SESSION_TTL_SECONDS = int(os.getenv("SESSION_TTL_SECONDS", "3600"))  # 1 hora
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "true").lower() == "true"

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


# --- 3. Token de Sessão Assinado com HMAC-SHA-256 (Etapa 7) ---
def obter_chave_hmac() -> bytes:
    """Lê a chave secreta HMAC exclusivamente da variável de ambiente HMAC_SECRET_KEY."""
    chave = os.getenv("HMAC_SECRET_KEY", "").strip()
    if len(chave) < 32:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Variável de ambiente HMAC_SECRET_KEY ausente ou muito curta (mínimo 32 caracteres).",
        )
    return chave.encode("utf-8")


def criar_token_sessao(username: str) -> tuple[str, int]:
    """Cria token '<payload_base64url>.<assinatura_hmac_sha256>' com usuário e expiração."""
    exp = int(time.time()) + SESSION_TTL_SECONDS
    payload_bytes = json.dumps(
        {"sub": username, "exp": exp},
        separators=(",", ":"),
    ).encode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(payload_bytes).decode("ascii").rstrip("=")

    assinatura = hmac.new(
        obter_chave_hmac(),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()

    return f"{payload_b64}.{assinatura}", exp


def validar_token_sessao(token: str) -> dict[str, object]:
    """Valida assinatura HMAC em tempo constante (hmac.compare_digest) e expiração."""
    partes = token.split(".")
    if len(partes) != 2:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token de sessão malformado.",
        )

    payload_b64, assinatura_recebida = partes
    assinatura_esperada = hmac.new(
        obter_chave_hmac(),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()

    # Comparação em tempo constante para evitar vazamento por tempo de resposta (timing attack)
    if not hmac.compare_digest(assinatura_recebida, assinatura_esperada):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token de sessão inválido ou adulterado.",
        )

    try:
        padding = "=" * (-len(payload_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_b64 + padding).decode("utf-8"))
        username = payload["sub"]
        exp = int(payload["exp"])
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Payload do token inválido.",
        )

    if int(time.time()) >= exp:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sessão expirada.",
        )

    return {"username": username, "exp": exp}


# --- 4. Aplicação FastAPI (porta padrão 8000 conforme INTEGRACAO.md) ---
app = FastAPI(title="Cartório Norte — Portal de Documentos")


class Credenciais(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=128)


@app.get("/")
def home() -> dict[str, object]:
    """Rota raiz canônica (INTEGRACAO.md)."""
    return {
        "servico": "Cartório Norte — Portal de Documentos",
        "dominio": "docs.cartorio-norte.lab",
        "status": "operacional",
        "docs": "/docs",
    }


@app.get("/health")
def health() -> dict[str, object]:
    """Confere se a API está no ar e mostra os parâmetros ativos (sem expor segredos)."""
    return {
        "status": "ok",
        "dominio": "docs.cartorio-norte.lab",
        "argon2id": {
            "memory_mib": ARGON2_MEMORY_KIB // 1024,
            "memory_kib": ARGON2_MEMORY_KIB,
            "time_cost": ARGON2_TIME_COST,
            "parallelism": ARGON2_PARALLELISM,
        },
        "sessao": {
            "cookie_name": SESSION_COOKIE_NAME,
            "cookie_secure": COOKIE_SECURE,
            "samesite": "lax",
            "ttl_seconds": SESSION_TTL_SECONDS,
            "hmac_configurado": len(os.getenv("HMAC_SECRET_KEY", "").strip()) >= 32,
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
def login(dados: Credenciais, response: Response) -> dict[str, object]:
    """Autentica via Argon2id e emite cookie de sessão seguro assinado com HMAC-SHA-256."""
    inicio = time.perf_counter()

    with conectar_banco() as conn:
        usuario = conn.execute(
            "SELECT username, password_hash FROM users WHERE username = ?",
            (dados.username,),
        ).fetchone()

    if usuario is None:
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

    token, exp = criar_token_sessao(usuario["username"])
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax",
        path="/",
    )

    tempo_ms = round((time.perf_counter() - inicio) * 1000.0, 2)
    return {
        "mensagem": "Login realizado com sucesso.",
        "username": usuario["username"],
        "tempo_login_ms": tempo_ms,
        "sessao_expira_em": datetime.fromtimestamp(exp, tz=timezone.utc).isoformat(),
    }


@app.get("/me")
def me(session_token: str | None = Cookie(default=None)) -> dict[str, object]:
    """Rota protegida por sessão: valida o cookie assinado com HMAC-SHA-256."""
    if not session_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sessão ausente. Faça login primeiro.",
        )

    dados_sessao = validar_token_sessao(session_token)
    return {
        "autenticado": True,
        "username": dados_sessao["username"],
        "sessao_expira_em": datetime.fromtimestamp(
            int(dados_sessao["exp"]),
            tz=timezone.utc,
        ).isoformat(),
    }


@app.post("/logout")
def logout(response: Response) -> dict[str, str]:
    """Encerra a sessão removendo o cookie do cliente."""
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return {"mensagem": "Logout realizado com sucesso."}


@app.get("/admin")
def admin(
    x_client_verify: str | None = Header(default=None),
    x_client_cert_dn: str | None = Header(default=None),
) -> dict[str, object]:
    """Rota reservada para a integração com mTLS + CRL no Nginx (INTEGRACAO.md)."""
    return {
        "area": "admin",
        "mtls_verify": x_client_verify or "nao-enviado",
        "mtls_client_cert_dn": x_client_cert_dn or "nao-enviado",
    }
