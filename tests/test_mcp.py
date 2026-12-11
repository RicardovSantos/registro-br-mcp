"""Testes com RDAP e WHOIS de mentira. Nada sai para a internet."""

import asyncio
import json
import os
import sys
from datetime import timedelta

import httpx
import pytest

SEGREDO = "segredo-de-teste-com-mais-de-24-chars"
os.environ["MCP_SECRET"] = SEGREDO
os.environ["DADOS_DIR"] = "/tmp/registro-br-mcp-teste"
os.environ["DOMINIOS_INICIAIS"] = "exemplo.com.br,loja-exemplo.com.br"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shutil  # noqa: E402

shutil.rmtree(os.environ["DADOS_DIR"], ignore_errors=True)

from app import registro, server  # noqa: E402
from app.registro import Consulta, ErroConsulta, normalizar_dominio  # noqa: E402


def rdap(exp, extra_eventos=()):
    return {"objectClassName": "domain", "ldhName": "x",
            "events": [{"eventAction": "registration", "eventDate": "2019-03-01T00:00:00Z"},
                       {"eventAction": "last changed", "eventDate": "2026-01-10T12:00:00Z"},
                       *([{"eventAction": "expiration", "eventDate": exp}] if exp else []), *extra_eventos],
            "status": ["active"], "nameservers": [{"ldhName": "ATHENA.NS.CLOUDFLARE.COM"}],
            "secureDNS": {"delegationSigned": False},
            "entities": [{"vcardArray": ["vcard", [["fn", {}, "text", "Fulano Titular"]]],
                          "email": "titular@exemplo.com"}]}


def depois(dias):
    return (registro.hoje() + timedelta(days=dias)).isoformat() + "T00:00:00Z"


class Falsa:
    def __init__(self):
        self.rdap = {}  # dominio -> (status, corpo)
        self.whois = {}
        self.chamadas = []

    def handler(self, req: httpx.Request):
        d = req.url.path.rsplit("/", 1)[-1]
        self.chamadas.append(d)
        st, corpo = self.rdap.get(d, (404, {"errorCode": 404}))
        return httpx.Response(st, json=corpo)

    async def whois_fn(self, d):
        self.chamadas.append("whois:" + d)
        if d not in self.whois:
            raise ErroConsulta("whois fora")
        return self.whois[d]


@pytest.fixture()
def falsa(monkeypatch):
    f = Falsa()
    c = Consulta(httpx.AsyncClient(transport=httpx.MockTransport(f.handler), follow_redirects=True),
                 whois_fn=f.whois_fn)
    monkeypatch.setattr(server, "consulta", c)
    for d in server.dominios.lista():
        server.dominios.remover(d)
    for d in ("exemplo.com.br", "loja-exemplo.com.br", "vencido.com.br"):
        server.dominios.adicionar(d)
    return f


def rodar(coro):
    return asyncio.run(coro)


def test_normalizar():
    assert normalizar_dominio("https://www.Exemplo.com.BR/pagina?x=1") == "exemplo.com.br"
    assert normalizar_dominio("exemplo.com.br.") == "exemplo.com.br"
    for ruim in ("", "semponto", "a b.com.br", "http://", "-x.com.br"):
        with pytest.raises(ErroConsulta):
            normalizar_dominio(ruim)


def test_vencimentos_ordena_e_classifica(falsa):
    falsa.rdap["exemplo.com.br"] = (200, rdap(depois(200)))
    falsa.rdap["loja-exemplo.com.br"] = (200, rdap(depois(20)))
    falsa.rdap["vencido.com.br"] = (200, rdap(depois(-3)))
    saida = rodar(server.vencimentos())
    j = json.loads(saida)
    assert [x["dominio"] for x in j["dominios"]] == ["vencido.com.br", "loja-exemplo.com.br", "exemplo.com.br"]
    assert j["dominios"][0]["alerta"].startswith("VENCIDO")
    assert j["dominios"][1]["alerta"].startswith("atenção")
    assert j["dominios"][2]["alerta"] == "ok"
    assert j["resumo"]["vencidos"] == 1 and j["resumo"]["vencem_em_30_dias"] == 1
    assert "titular@exemplo.com" not in saida and "Fulano" not in saida  # dado do titular nunca sai


def test_filtro_por_dias(falsa):
    falsa.rdap["exemplo.com.br"] = (200, rdap(depois(200)))
    falsa.rdap["loja-exemplo.com.br"] = (200, rdap(depois(20)))
    falsa.rdap["vencido.com.br"] = (200, rdap(depois(-3)))
    j = json.loads(rodar(server.vencimentos(dias=30, atualizar=True)))
    assert [x["dominio"] for x in j["dominios"]] == ["vencido.com.br", "loja-exemplo.com.br"]


def test_whois_completa_quando_rdap_vem_sem_data(falsa):
    falsa.rdap["exemplo.com.br"] = (200, rdap(None))
    falsa.whois["exemplo.com.br"] = (
        "% Copyright Registro.br\ndomain:      exemplo.com.br\nowner:       SEGREDO DO TITULAR\n"
        "nserver:     athena.ns.cloudflare.com\ncreated:     20190301 #12345\n"
        "changed:     20260110 #99\nexpires:     20271024 #55\nstatus:      published\n")
    j = json.loads(rodar(server.ver_dominio("exemplo.com.br")))
    assert j["expira_em"] == "2027-10-24" and j["fonte"] == "rdap+whois"
    assert "SEGREDO" not in json.dumps(j)


def test_whois_quando_rdap_cai(falsa):
    falsa.rdap["exemplo.com.br"] = (500, {"erro": "x"})
    falsa.whois["exemplo.com.br"] = "domain: exemplo.com.br\nexpires: 20271024 #1\nstatus: published\n"
    j = json.loads(rodar(server.ver_dominio("exemplo.com.br")))
    assert j["expira_em"] == "2027-10-24" and j["fonte"] == "whois" and j["avisos"]


def test_nao_registrado(falsa):
    j = json.loads(rodar(server.ver_dominio("naoexiste-xyz.com.br")))
    assert j["situacao"].startswith("não registrado")


def test_falha_total_nao_inventa_data(falsa):
    falsa.rdap["exemplo.com.br"] = (500, {})
    saida = rodar(server.ver_dominio("exemplo.com.br"))
    assert saida.startswith("Erro:")
    j = json.loads(rodar(server.vencimentos(atualizar=True)))
    assert any(x["dominio"] == "exemplo.com.br" and "erro" in x for x in j["sem_data_ou_com_erro"])


def test_fonte_sem_data_avisa(falsa):
    falsa.rdap["exemplo.com.br"] = (200, rdap(None))
    falsa.whois["exemplo.com.br"] = "domain: exemplo.com.br\nstatus: published\n"
    j = json.loads(rodar(server.ver_dominio("exemplo.com.br")))
    assert j["expira_em"] is None and any("não informou" in a for a in j["avisos"])


def test_cache_e_atualizar(falsa):
    falsa.rdap["exemplo.com.br"] = (200, rdap(depois(100)))
    rodar(server.ver_dominio("exemplo.com.br"))
    rodar(server.ver_dominio("exemplo.com.br"))
    assert falsa.chamadas.count("exemplo.com.br") == 1
    rodar(server.ver_dominio("exemplo.com.br", atualizar=True))
    assert falsa.chamadas.count("exemplo.com.br") == 2


def test_dominio_fora_do_br_usa_rdap_geral(falsa):
    visto = []
    orig = falsa.handler

    def h(req):
        visto.append(str(req.url))
        return orig(req)
    server.consulta.http = httpx.AsyncClient(transport=httpx.MockTransport(h), follow_redirects=True)
    falsa.rdap["exemplo.uk"] = (200, rdap(depois(300)))
    j = json.loads(rodar(server.ver_dominio("exemplo.uk")))
    assert visto[0].startswith("https://rdap.org/domain/") and j["dias_restantes"] in (299, 300)
    assert not any(c.startswith("whois:") for c in falsa.chamadas)  # whois só para .br


def test_adicionar_remover_listar(falsa):
    falsa.rdap["novo.com.br"] = (200, rdap(depois(90)))
    j = json.loads(rodar(server.adicionar_dominios(["https://www.novo.com.br | Cliente Teste", "exemplo.com.br",
                                                    "livre-xyz.com.br"])))
    assert j["adicionados"] == ["novo.com.br", "livre-xyz.com.br"] and j["ja_estavam_na_lista"] == ["exemplo.com.br"]
    assert any("livre-xyz.com.br" in a for a in j["avisos"])
    lista = json.loads(rodar(server.listar_dominios()))
    assert {"dominio": "novo.com.br", "nota": "Cliente Teste"}.items() <= next(
        x for x in lista["dominios"] if x["dominio"] == "novo.com.br").items()
    assert "saiu da lista" in rodar(server.remover_dominio("novo.com.br"))
    assert "não estava" in rodar(server.remover_dominio("novo.com.br"))
    assert "Erro" in rodar(server.adicionar_dominios(["isso não é domínio"]))
    assert "Erro" in rodar(server.adicionar_dominios([f"d{i}.com.br" for i in range(21)]))


def test_resposta_bruta_mascara(falsa):
    falsa.rdap["exemplo.com.br"] = (200, {"events": [], "token": "abc123456789", "ldhName": "exemplo.com.br"})
    saida = rodar(server.resposta_bruta("exemplo.com.br"))
    assert "abc123456789" not in saida and "••••" in saida


def test_testar_conexao(falsa):
    falsa.rdap["registro.br"] = (200, rdap(depois(900)))
    falsa.whois["registro.br"] = "domain: registro.br\nexpires: 20300101 #1\n"
    j = json.loads(rodar(server.testar_conexao()))
    assert j["conexao"] == "ok" and j["rdap"]["ok"] and j["whois"]["ok"]


def test_http_seguranca():
    app = server.criar_app()

    async def chamar(caminho, auth=None):
        resp = {}

        async def send(m):
            if m["type"] == "http.response.start":
                resp["status"] = m["status"]

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}
        hdr = [(b"authorization", auth.encode())] if auth else []
        await app({"type": "http", "path": caminho, "headers": hdr, "method": "GET", "query_string": b"",
                   "raw_path": caminho.encode(), "scheme": "http", "server": ("x", 80), "client": ("y", 1),
                   "http_version": "1.1"}, receive, send)
        return resp.get("status")

    assert rodar(chamar("/health")) == 200
    assert rodar(chamar("/mcp")) == 404
    assert rodar(chamar("/segredo-errado/mcp")) == 404
    assert rodar(chamar("/mcp", "Bearer errado")) == 404
