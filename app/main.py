"""Aplicação Web Mínima — Cartório Norte (Ficha 04).

Etapa 6: Cadastro e login usando Argon2id calibrado no hardware da equipe
         (m = 512 MiB / 524288 KiB, t = 2, p = 2 -> ~400 ms).
Etapa 7: Sessão segura em cookie (Secure, HttpOnly, SameSite, expiração)
         com token (usuário + expiração) assinado via HMAC-SHA-256 e
         verificado em tempo constante com hmac.compare_digest.
Etapa 8: Dados em repouso com Envelope Encryption (DEK aleatória de 256 bits
         por arquivo + AES-256-GCM com nonce único + DEK cifrada com KEK
         externa fora do repositório; verificação da tag antes do download).
"""

import base64
import hashlib
import hmac
import json
import os
import re
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import Cookie, FastAPI, File, Header, HTTPException, Response, UploadFile, status
from pydantic import BaseModel, Field

# --- 1. Configurações (Ficha 04 + Contrato INTEGRACAO.md) ---
DB_PATH = Path(os.getenv("DATABASE_PATH", "app/cartorio.db"))
STORAGE_DIR = Path(os.getenv("STORAGE_DIR", "app/storage"))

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
    STORAGE_DIR.mkdir(parents=True, exist_ok=True)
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
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS files (
                file_id TEXT PRIMARY KEY,
                owner TEXT NOT NULL,
                filename TEXT NOT NULL,
                content_type TEXT NOT NULL,
                storage_path TEXT NOT NULL,
                dek_nonce_hex TEXT NOT NULL,
                encrypted_dek_hex TEXT NOT NULL,
                file_nonce_hex TEXT NOT NULL,
                created_at TEXT NOT NULL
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


def exigir_sessao(session_token: str | None) -> dict[str, object]:
    if not session_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sessão ausente. Faça login primeiro.",
        )
    return validar_token_sessao(session_token)


# --- 4. Cifragem em Repouso — Envelope Encryption com AES-256-GCM (Etapa 8) ---
def obter_kek() -> bytes:
    """Lê a chave mestra (KEK, 256 bits) fora do repositório via MASTER_KEK_PATH ou MASTER_KEK_HEX."""
    kek_path = os.getenv("MASTER_KEK_PATH", "").strip()
    kek_hex = os.getenv("MASTER_KEK_HEX", "").strip()

    if kek_path:
        caminho = Path(kek_path)
        if not caminho.is_file():
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Arquivo da chave mestra (MASTER_KEK_PATH) não encontrado.",
            )
        bruto = caminho.read_bytes()
        if len(bruto) == 32:
            return bruto
        try:
            kek = bytes.fromhex(bruto.decode("utf-8").strip())
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Formato inválido na chave mestra (use 32 bytes brutos ou 64 caracteres hex).",
            )
        if len(kek) != 32:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="A chave mestra (KEK) deve ter exatamente 256 bits (32 bytes).",
            )
        return kek

    if kek_hex:
        try:
            kek = bytes.fromhex(kek_hex)
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="MASTER_KEK_HEX deve conter 64 caracteres hexadecimais (256 bits).",
            )
        if len(kek) != 32:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="MASTER_KEK_HEX deve ter exatamente 256 bits (64 caracteres hex).",
            )
        return kek

    raise HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail="Chave mestra não configurada. Defina MASTER_KEK_PATH ou MASTER_KEK_HEX.",
    )


def kek_configurada() -> bool:
    try:
        obter_kek()
        return True
    except HTTPException:
        return False


# --- 5. Aplicação FastAPI (porta padrão 8000 conforme INTEGRACAO.md) ---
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
        "armazenamento": {
            "algoritmo": "AES-256-GCM (Envelope Encryption)",
            "storage_dir": str(STORAGE_DIR),
            "kek_configurada": kek_configurada(),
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
    dados_sessao = exigir_sessao(session_token)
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
    """Encerra a sessão removendo o cookie do cliente com os mesmos atributos de segurança."""
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax",
    )
    return {"mensagem": "Logout realizado com sucesso."}


@app.post("/upload", status_code=status.HTTP_201_CREATED)
async def upload(
    file: UploadFile = File(...),
    session_token: str | None = Cookie(default=None),
) -> dict[str, object]:
    """Cifra o arquivo em repouso usando DEK aleatória de 256 bits + AES-256-GCM + KEK externa."""
    sessao = exigir_sessao(session_token)
    kek = obter_kek()
    conteudo = await file.read()

    if not conteudo:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Arquivo vazio não permitido.",
        )

    file_id = str(uuid.uuid4())
    aad = file_id.encode("utf-8")

    # 1. Gera DEK aleatória de 256 bits exclusiva para este arquivo
    dek = AESGCM.generate_key(bit_length=256)

    # 2. Cifra o arquivo com AES-256-GCM usando nonce novo de 12 bytes (retorna ciphertext + tag de 16 bytes)
    file_nonce = os.urandom(12)
    cifrado_com_tag = AESGCM(dek).encrypt(file_nonce, conteudo, aad)

    # Grava em disco: nonce (12 B) + texto cifrado + tag (16 B)
    STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    storage_path = STORAGE_DIR / f"{file_id}.enc"
    storage_path.write_bytes(file_nonce + cifrado_com_tag)

    # 3. Cifra a DEK com a chave mestra externa (KEK) usando nonce próprio de 12 bytes
    dek_nonce = os.urandom(12)
    dek_cifrada = AESGCM(kek).encrypt(dek_nonce, dek, aad)

    bruto_nome = Path(file.filename or "documento.bin").name
    filename = re.sub(r"[^A-Za-z0-9._-]", "_", bruto_nome).strip("._") or "documento.bin"
    content_type = file.content_type or "application/octet-stream"
    created_at = datetime.now(timezone.utc).isoformat()

    with conectar_banco() as conn:
        conn.execute(
            """
            INSERT INTO files (
                file_id, owner, filename, content_type, storage_path,
                dek_nonce_hex, encrypted_dek_hex, file_nonce_hex, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                file_id,
                str(sessao["username"]),
                filename,
                content_type,
                storage_path.as_posix(),
                dek_nonce.hex(),
                dek_cifrada.hex(),
                file_nonce.hex(),
                created_at,
            ),
        )
        conn.commit()

    return {
        "mensagem": "Arquivo cifrado e armazenado com sucesso.",
        "file_id": file_id,
        "filename": filename,
        "storage_path": storage_path.as_posix(),
        "algoritmo": "AES-256-GCM",
        "tamanho_original_bytes": len(conteudo),
        "tamanho_em_disco_bytes": len(file_nonce) + len(cifrado_com_tag),
    }


@app.get("/download/{file_id}")
def download(
    file_id: str,
    session_token: str | None = Cookie(default=None),
) -> Response:
    """Decifra a DEK com a KEK e verifica a tag AEAD ANTES de entregar qualquer byte."""
    sessao = exigir_sessao(session_token)
    kek = obter_kek()

    with conectar_banco() as conn:
        registro = conn.execute(
            "SELECT * FROM files WHERE file_id = ?",
            (file_id,),
        ).fetchone()

    if registro is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Arquivo não encontrado.",
        )

    if registro["owner"] != str(sessao["username"]):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Sem permissão para acessar este arquivo.",
        )

    storage_path = Path(registro["storage_path"])
    if not storage_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Objeto cifrado ausente no disco.",
        )

    dados_disco = storage_path.read_bytes()
    if len(dados_disco) < 12 + 16:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Falha de integridade: arquivo cifrado truncado.",
        )

    aad = file_id.encode("utf-8")
    file_nonce = dados_disco[:12]
    cifrado_com_tag = dados_disco[12:]

    # 1. Recupera a DEK decifrando-a com a KEK externa
    try:
        dek = AESGCM(kek).decrypt(
            bytes.fromhex(registro["dek_nonce_hex"]),
            bytes.fromhex(registro["encrypted_dek_hex"]),
            aad,
        )
    except InvalidTag:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Falha de integridade: DEK adulterada ou KEK incompatível.",
        )

    # 2. Verifica a tag AEAD do arquivo ANTES de entregar qualquer byte ao cliente
    try:
        plaintext = AESGCM(dek).decrypt(file_nonce, cifrado_com_tag, aad)
    except InvalidTag:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Falha de integridade: arquivo adulterado ou corrompido em disco (tag AEAD inválida).",
        )

    nome_seguro = re.sub(r"[^A-Za-z0-9._-]", "_", str(registro["filename"])).strip("._") or "documento.bin"
    return Response(
        content=plaintext,
        media_type=registro["content_type"],
        headers={"Content-Disposition": f'attachment; filename="{nome_seguro}"'},
    )


@app.get("/admin")
def admin(
    x_client_verify: str | None = Header(default=None),
    x_client_cert_dn: str | None = Header(default=None),
) -> dict[str, object]:
    """Rota protegida por mTLS + CRL no Nginx com defesa em profundidade no backend."""
    if x_client_verify != "SUCCESS" or not x_client_cert_dn:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Acesso negado: autenticação mTLS válida obrigatória.",
        )
    return {
        "area": "admin",
        "mtls_verify": x_client_verify,
        "mtls_client_cert_dn": x_client_cert_dn,
    }
