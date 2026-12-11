"""Mascaramento de segredos e trilha de auditoria."""

from __future__ import annotations

import json
import os
import re
import threading
from datetime import datetime, timezone
from typing import Any

CHAVE_SENSIVEL = re.compile(
    r"(pass|pwd|secret|token|key|private|credential|auth|cookie|session|salt|dsn|"
    r"database_url|db_url|connection|signature|webhook)",
    re.IGNORECASE,
)

PADROES_TEXTO = [
    (re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s@]+:)([^@\s]+)(@)"), r"\1••••\3"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1••••"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "••••(jwt)"),
    (re.compile(r"\b(sk|pk|rk|ghp|gho|ghs|xox[abp])[-_][A-Za-z0-9_-]{12,}\b"), "••••(chave)"),
]


def mascarar_texto(texto: str) -> str:
    for padrao, troca in PADROES_TEXTO:
        texto = padrao.sub(troca, texto)
    return texto


def valor_mascarado(v: str) -> str:
    return f"•••• ({len(v)} caracteres)" if v else ""


def mascarar(obj: Any) -> Any:
    """Percorre JSON e esconde segredos: chaves sensíveis e padrões em texto."""
    if isinstance(obj, dict):
        saida = {}
        for k, v in obj.items():
            if isinstance(v, (str, int, float)) and not isinstance(v, bool) and v != "" \
                    and CHAVE_SENSIVEL.search(str(k)) and not str(v).startswith("••••"):
                saida[k] = valor_mascarado(str(v))
            else:
                saida[k] = mascarar(v)
        return saida
    if isinstance(obj, list):
        return [mascarar(v) for v in obj]
    if isinstance(obj, str):
        return mascarar_texto(obj)
    return obj


class Auditoria:
    def __init__(self, caminho: str):
        self.caminho = caminho
        os.makedirs(os.path.dirname(caminho) or ".", exist_ok=True)
        self._lock = threading.Lock()

    def registrar(self, evento: str, **dados: Any) -> None:
        linha = {"quando": datetime.now(timezone.utc).isoformat(timespec="seconds"), "evento": evento,
                 **mascarar(dados)}
        try:
            with self._lock, open(self.caminho, "a", encoding="utf-8") as f:
                f.write(json.dumps(linha, ensure_ascii=False, default=str) + "\n")
        except OSError:
            pass  # auditoria nunca derruba a ação principal

    def ultimos(self, n: int) -> list[dict]:
        try:
            with open(self.caminho, encoding="utf-8") as f:
                linhas = f.readlines()[-n:]
        except FileNotFoundError:
            return []
        saida = []
        for l in linhas:
            try:
                saida.append(json.loads(l))
            except ValueError:
                pass
        return saida
