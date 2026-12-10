"""Falha Controlada 7 — Cookie e Token Desprotegidos (AMBIENTE ISOLADO DE LAB).

ATENÇÃO: Este servidor contém falhas INTENCIONAIS para demonstração em laboratório:
1. Servido em HTTP puro (sem TLS);
2. Cookie emitido SEM Secure, SEM HttpOnly e SEM SameSite;
3. Token emitido e aceito SEM assinatura HMAC (apenas JSON em Base64URL).

NUNCA usar em produção. A versão segura permanece intacta em app/main.py.
"""

import base64
import json
import time
from datetime import datetime, timezone

from fastapi import Cookie, FastAPI, HTTPException, Response, status
from pydantic import BaseModel

SESSION_COOKIE_NAME = "session_token"
SESSION_TTL_SECONDS = 3600

# Credenciais sintéticas apenas para o experimento isolado da Falha 7
USUARIO_SINTETICO = "escrevente1"
SENHA_SINTETICA = "SenhaSintetica!2026"

app = FastAPI(title="Cartório Norte — Lab Falha 07 (Vulnerável)")


class Credenciais(BaseModel):
    username: str
    password: str


def criar_token_sem_hmac(username: str) -> tuple[str, int]:
    """FALHA CONTROLADA: gera token apenas em Base64URL, SEM assinatura HMAC."""
    exp = int(time.time()) + SESSION_TTL_SECONDS
    payload_bytes = json.dumps(
        {"sub": username, "exp": exp},
        separators=(",", ":"),
    ).encode("utf-8")
    token = base64.urlsafe_b64encode(payload_bytes).decode("ascii").rstrip("=")
    return token, exp


def ler_token_sem_hmac(token: str) -> dict[str, object]:
    """FALHA CONTROLADA: confia cegamente no payload Base64URL sem verificar HMAC."""
    try:
        parte_payload = token.split(".")[0]
        padding = "=" * (-len(parte_payload) % 4)
        payload = json.loads(base64.urlsafe_b64decode(parte_payload + padding).decode("utf-8"))
        username = payload["sub"]
        exp = int(payload["exp"])
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token malformado.",
        )

    if int(time.time()) >= exp:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sessão expirada.",
        )

    return {"username": username, "exp": exp}


@app.post("/login")
def login_vulneravel(dados: Credenciais, response: Response) -> dict[str, object]:
    """Emite cookie SEM Secure e SEM HttpOnly e token SEM HMAC (sobre HTTP)."""
    if dados.username != USUARIO_SINTETICO or dados.password != SENHA_SINTETICA:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Credenciais inválidas.",
        )

    token, exp = criar_token_sem_hmac(dados.username)

    # FALHA CONTROLADA: secure=False, httponly=False, samesite=None
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_TTL_SECONDS,
        httponly=False,
        secure=False,
        samesite=None,
        path="/",
    )

    return {
        "mensagem": "Login (VULNERÁVEL - sem HMAC, sem Secure, sem HttpOnly).",
        "username": dados.username,
        "token_sem_hmac": token,
        "sessao_expira_em": datetime.fromtimestamp(exp, tz=timezone.utc).isoformat(),
    }


@app.get("/me")
def me_vulneravel(session_token: str | None = Cookie(default=None)) -> dict[str, object]:
    """Aceita qualquer token Base64URL alterado (sem validação de HMAC!)."""
    if not session_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sessão ausente.",
        )

    dados = ler_token_sem_hmac(session_token)
    return {
        "autenticado": True,
        "modo": "VULNERAVEL_SEM_HMAC",
        "username": dados["username"],
        "sessao_expira_em": datetime.fromtimestamp(int(dados["exp"]), tz=timezone.utc).isoformat(),
    }
