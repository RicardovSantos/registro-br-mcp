"""Consulta pública de domínios: RDAP (principal) e WHOIS do Registro.br (reserva). Só leitura.

Não entra na conta do Registro.br: tudo aqui vem de protocolos públicos, o mesmo que qualquer
pessoa consulta sobre qualquer domínio. A data de vencimento é a do registro oficial.
"""

from __future__ import annotations

import asyncio
import re
import time
from datetime import date, datetime, timedelta, timezone
from typing import Any, Awaitable, Callable

import httpx

FUSO = timezone(timedelta(hours=-3))  # Brasília
RDAP_BR = "https://rdap.registro.br/domain/{d}"
RDAP_GERAL = "https://rdap.org/domain/{d}"  # redireciona para o RDAP do registro certo (.com, .uk etc.)
WHOIS_BR = ("whois.registro.br", 43)

DOMINIO_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23}$")


class ErroConsulta(Exception):
    pass


def normalizar_dominio(texto: str) -> str:
    """'https://www.Site.com.br/x' -> 'site.com.br'. Informe o domínio registrado, não um subdomínio."""
    t = (texto or "").strip().lower()
    t = re.sub(r"^[a-z][a-z0-9+.-]*://", "", t)
    t = re.split(r"[/?#:]", t, maxsplit=1)[0].rstrip(".")
    if t.startswith("www."):
        t = t[4:]
    try:
        t = t.encode("idna").decode()
    except UnicodeError:
        raise ErroConsulta(f"Domínio inválido: '{texto}'")
    if not DOMINIO_RE.fullmatch(t):
        raise ErroConsulta(f"Domínio inválido: '{texto}'. Exemplo: exemplo.com.br")
    return t


def e_br(dominio: str) -> bool:
    return dominio.endswith(".br")


def hoje() -> date:
    return datetime.now(FUSO).date()


def parse_data(v: Any) -> date | None:
    """Pega só a data como foi escrita (2027-10-24T00:00:00Z ou 20271024), sem converter fuso."""
    m = re.match(r"^\s*(\d{4})-?(\d{2})-?(\d{2})", str(v or ""))
    if not m:
        return None
    try:
        return date(int(m[1]), int(m[2]), int(m[3]))
    except ValueError:
        return None


def classificar(dias: int | None) -> str:
    if dias is None:
        return "sem data de vencimento"
    if dias < 0:
        return f"VENCIDO há {-dias} dia(s)"
    if dias <= 7:
        return "URGENTE: vence em até 7 dias"
    if dias <= 30:
        return "atenção: vence em até 30 dias"
    if dias <= 60:
        return "fique de olho: vence em até 60 dias"
    return "ok"


# ------------------------------------------------------------------ interpretação

def interpretar_rdap(j: dict) -> dict:
    eventos: dict[str, Any] = {}
    for e in j.get("events") or []:
        eventos.setdefault(str(e.get("eventAction", "")).strip().lower(), e.get("eventDate"))
    expira = next((parse_data(v) for k, v in eventos.items() if "expir" in k), None)
    registrado = parse_data(eventos.get("registration"))
    alterado = parse_data(eventos.get("last changed"))
    ns = [str(n.get("ldhName", "")).lower() for n in j.get("nameservers") or [] if n.get("ldhName")]
    seguro = j.get("secureDNS") or {}
    return {"expira_em": expira, "registrado_em": registrado, "alterado_em": alterado,
            "status": [str(s) for s in j.get("status") or []], "nameservers": ns,
            "dnssec": seguro.get("delegationSigned") if isinstance(seguro, dict) else None}


def interpretar_whois(texto: str) -> dict:
    """WHOIS do Registro.br. Deliberadamente ignora dados do titular (owner, ownerid, e-mails)."""
    if re.search(r"(?i)no match for|not found", texto):
        return {"nao_registrado": True}
    campos: dict[str, list[str]] = {}
    for linha in texto.splitlines():
        if linha.startswith("%") or ":" not in linha:
            continue
        k, v = linha.split(":", 1)
        v = re.sub(r"\s+#\d+\s*$", "", v.strip())
        if v:
            campos.setdefault(k.strip().lower(), []).append(v)
    primeiro = lambda k: (campos.get(k) or [None])[0]  # noqa: E731
    ns = [v.split()[0].lower() for v in campos.get("nserver", [])]
    return {"expira_em": parse_data(primeiro("expires")), "registrado_em": parse_data(primeiro("created")),
            "alterado_em": parse_data(primeiro("changed")), "status": campos.get("status", []),
            "nameservers": ns, "dnssec": True if campos.get("dsrecord") else None}


# ------------------------------------------------------------------ rede

async def whois_registro_br(dominio: str, timeout: float = 10.0) -> str:
    host, porta = WHOIS_BR
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, porta), timeout)
        writer.write(f"{dominio}\r\n".encode())
        await writer.drain()
        dados = await asyncio.wait_for(reader.read(100_000), timeout)
        writer.close()
    except (OSError, asyncio.TimeoutError) as e:
        raise ErroConsulta(f"WHOIS do Registro.br não respondeu ({type(e).__name__}).")
    return dados.decode("utf-8", errors="replace")


class Consulta:
    def __init__(self, cliente: httpx.AsyncClient | None = None,
                 whois_fn: Callable[[str], Awaitable[str]] | None = None,
                 ttl_s: int = 6 * 3600, concorrencia: int = 3):
        self.http = cliente or httpx.AsyncClient(timeout=15.0, follow_redirects=True,
                                                 headers={"User-Agent": "registro-br-mcp/1.0 (+https://github.com/RicardovSantos/registro-br-mcp)"})
        self.whois_fn = whois_fn or whois_registro_br
        self.ttl_s = ttl_s
        self._sem = asyncio.Semaphore(concorrencia)
        self._cache: dict[str, tuple[float, dict]] = {}

    async def rdap_bruto(self, dominio: str) -> tuple[int, Any]:
        url = (RDAP_BR if e_br(dominio) else RDAP_GERAL).format(d=dominio)
        try:
            r = await self.http.get(url, headers={"Accept": "application/rdap+json, application/json"})
        except httpx.HTTPError as e:
            raise ErroConsulta(f"RDAP indisponível ({type(e).__name__}).")
        try:
            corpo: Any = r.json()
        except ValueError:
            corpo = r.text[:2000]
        return r.status_code, corpo

    async def _buscar(self, dominio: str) -> dict:
        avisos: list[str] = []
        dados: dict | None = None
        fonte = ""
        try:
            status, corpo = await self.rdap_bruto(dominio)
            if status == 404:
                return {"nao_registrado": True, "fonte": "rdap", "avisos": []}
            if status == 429:
                avisos.append("RDAP limitou as consultas (429).")
            elif status != 200 or not isinstance(corpo, dict):
                avisos.append(f"RDAP respondeu {status}.")
            else:
                dados, fonte = interpretar_rdap(corpo), "rdap"
        except ErroConsulta as e:
            avisos.append(str(e))

        if e_br(dominio) and (dados is None or dados.get("expira_em") is None):
            try:
                w = interpretar_whois(await self.whois_fn(dominio))
                if w.get("nao_registrado"):
                    return {"nao_registrado": True, "fonte": "whois", "avisos": avisos}
                if dados is None:
                    dados, fonte = w, "whois"
                else:  # RDAP veio sem a data: completa com o WHOIS
                    for k, v in w.items():
                        if dados.get(k) in (None, [], "") and v not in (None, [], ""):
                            dados[k] = v
                    fonte = "rdap+whois"
            except ErroConsulta as e:
                avisos.append(str(e))

        if dados is None:
            raise ErroConsulta("Nenhuma fonte respondeu para " + dominio + ": " + " ".join(avisos))
        if dados.get("expira_em") is None:
            avisos.append("A fonte não informou a data de vencimento. Use resposta_bruta para ver o que veio.")
        return {**dados, "fonte": fonte, "avisos": avisos}

    async def consultar(self, dominio: str, atualizar: bool = False) -> dict:
        d = normalizar_dominio(dominio)
        agora = time.time()
        achado = self._cache.get(d)
        if achado and not atualizar and agora - achado[0] < self.ttl_s:
            base, consultado = achado[1], achado[0]
        else:
            async with self._sem:
                base, consultado = await self._buscar(d), time.time()
            if not base["avisos"] or base.get("nao_registrado") or base.get("expira_em"):
                self._cache[d] = (consultado, base)
        return self._final(d, base, consultado)

    @staticmethod
    def _final(d: str, base: dict, consultado: float) -> dict:
        quando = datetime.fromtimestamp(consultado, FUSO).isoformat(timespec="minutes")
        if base.get("nao_registrado"):
            return {"dominio": d, "situacao": "não registrado (provavelmente livre)",
                    "fonte": base.get("fonte"), "consultado_em": quando, "avisos": base.get("avisos", [])}
        exp = base.get("expira_em")
        dias = (exp - hoje()).days if exp else None
        iso = lambda v: v.isoformat() if v else None  # noqa: E731
        return {"dominio": d, "situacao": "registrado", "expira_em": iso(exp), "dias_restantes": dias,
                "alerta": classificar(dias), "registrado_em": iso(base.get("registrado_em")),
                "alterado_em": iso(base.get("alterado_em")), "status": base.get("status", []),
                "nameservers": base.get("nameservers", []), "dnssec": base.get("dnssec"),
                "fonte": base.get("fonte"), "consultado_em": quando, "avisos": base.get("avisos", [])}
