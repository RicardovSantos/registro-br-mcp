"""Lista de domínios vigiados (arquivo JSON no volume /data)."""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone


class Dominios:
    def __init__(self, arquivo: str, iniciais: list[str]):
        self.arquivo = arquivo
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(arquivo) or ".", exist_ok=True)
        if os.path.exists(arquivo):
            self._dados = self._ler()
        else:  # primeira subida: semeia com DOMINIOS_INICIAIS
            self._dados = {d: {"nota": "", "adicionado_em": self._agora()} for d in iniciais}
            self._gravar()

    @staticmethod
    def _agora() -> str:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    def _ler(self) -> dict:
        try:
            with open(self.arquivo, encoding="utf-8") as f:
                return json.load(f).get("dominios", {})
        except (OSError, ValueError):
            return {}

    def _gravar(self) -> None:
        tmp = self.arquivo + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"dominios": self._dados}, f, ensure_ascii=False, indent=2)
            os.replace(tmp, self.arquivo)
        except OSError:
            pass  # sem volume a lista vale só até reiniciar; o DOMINIOS_INICIAIS repõe a base

    def lista(self) -> list[str]:
        with self._lock:
            return sorted(self._dados)

    def detalhes(self) -> dict:
        with self._lock:
            return dict(self._dados)

    def adicionar(self, dominio: str, nota: str = "") -> bool:
        with self._lock:
            novo = dominio not in self._dados
            if novo:
                self._dados[dominio] = {"nota": nota[:200], "adicionado_em": self._agora()}
            elif nota:
                self._dados[dominio]["nota"] = nota[:200]
            self._gravar()
            return novo

    def remover(self, dominio: str) -> bool:
        with self._lock:
            existia = self._dados.pop(dominio, None) is not None
            if existia:
                self._gravar()
            return existia
