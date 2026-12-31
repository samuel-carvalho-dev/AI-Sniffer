"""Testes das vigias e da IA. Rode com: py -m unittest discover testes"""

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from scapy.all import ARP, DNS, DNSQR, IP, TCP, UDP, Ether, Raw

import demonstracao as demo
import ia
import relatorio
from coleta import Coleta
from leitura import eh_local, site_do_https, tipo
from vigias import vigiar


def rodar(pacotes, aparelhos=None):
    coleta = Coleta({demo.PC})
    for pacote in pacotes:
        coleta.anotar(Ether(bytes(pacote)))
    return coleta, vigiar(coleta, aparelhos or {}, demo.ProgramasDeMentira())


def ola_do_https(site):
    """Monta um ClientHello pequeno, com o nome do site dentro."""
    nome = site.encode()
    item = b"\x00" + len(nome).to_bytes(2, "big") + nome
    sni = b"\x00\x00" + (len(item) + 2).to_bytes(2, "big") + len(item).to_bytes(2, "big") + item
    outra = b"\x00\x17\x00\x00"
    extensoes = outra + sni
    corpo = (b"\x03\x03" + b"r" * 32 + b"\x20" + b"s" * 32 + b"\x00\x02\x13\x01" + b"\x01\x00"
             + len(extensoes).to_bytes(2, "big") + extensoes)
    mensagem = b"\x01" + len(corpo).to_bytes(3, "big") + corpo
    return b"\x16\x03\x01" + len(mensagem).to_bytes(2, "big") + mensagem


class Leitura(unittest.TestCase):
    def test_tipos(self):
        base = Ether() / IP(src="192.168.0.10", dst="203.0.113.1")
        self.assertEqual(tipo(base / TCP(dport=443)), "Web")
        self.assertEqual(tipo(base / UDP(sport=5000, dport=443)), "Web")
        self.assertEqual(tipo(base / UDP(sport=5353, dport=5353) / DNS()), "Rede local")
        self.assertEqual(tipo(base / UDP(dport=53) / DNS()), "DNS")
        self.assertEqual(tipo(Ether() / ARP()), "Rede local")
        self.assertEqual(tipo(base / UDP(sport=9999, dport=9999)), "Outro")

    def test_nome_do_site_no_https(self):
        dados = ola_do_https("www.example.com")
        self.assertEqual(site_do_https(dados), "www.example.com")
        for corte in range(len(dados)):              # pacote cortado não pode dar erro
            self.assertIn(site_do_https(dados[:corte]), (None, "www.example.com"))

    def test_endereco_local(self):
        self.assertTrue(eh_local("192.168.0.1"))
        self.assertTrue(eh_local("fe80::1"))
        self.assertFalse(eh_local("203.0.113.1"))
        self.assertFalse(eh_local("2001:db8::1"))

    def test_pacote_torto_nao_para_a_captura(self):
        torto = Ether() / IP(src=demo.PC, dst="203.0.113.1") / UDP(sport=1, dport=53) / Raw(b"\x00\x01lixo")
        coleta, _ = rodar([torto])
        self.assertEqual(coleta.pacotes, 1)


class Vigias(unittest.TestCase):
    def nomes(self, alertas):
        return {a["vigia"] for a in alertas}

    def test_rede_calma(self):
        rede = [demo.arp(demo.TV, demo.TV_MAC, demo.ROTEADOR)] * 16
        _, alertas = rodar(rede, demo.APARELHOS)
        self.assertEqual(alertas, [])

    def test_varredura_da_rede_tem_limite(self):
        def procurar(quantos):
            return [demo.arp(demo.TV, demo.TV_MAC, f"192.168.0.{n}") for n in range(100, 100 + quantos)]
        self.assertNotIn("Varredura da rede", self.nomes(rodar(procurar(10))[1]))
        self.assertIn("Varredura da rede", self.nomes(rodar(procurar(11))[1]))

    def test_dois_donos_do_mesmo_ip(self):
        rede = [demo.arp(demo.ROTEADOR, demo.ROTEADOR_MAC, demo.PC), demo.arp(demo.ROTEADOR, demo.INTRUSO_MAC, demo.PC)]
        self.assertIn("IP com dois donos", self.nomes(rodar(rede)[1]))

    def test_senha_por_telnet(self):
        rede = [demo.ida("203.0.113.5", TCP(sport=5000, dport=23, flags="PA"), b"senha")]
        alertas = rodar(rede)[1]
        self.assertEqual([a["gravidade"] for a in alertas if a["vigia"] == "Sem criptografia"], ["alto"])

    def test_dns_estranho(self):
        letras = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7"
        rede = [Ether() / IP(src=demo.PC, dst=demo.ROTEADOR) / UDP(sport=4000, dport=53)
                / DNS(qd=DNSQR(qname=f"{letras[n:]}{letras[:n]}.example.com")) for n in range(6)]
        self.assertIn("DNS estranho", self.nomes(rodar(rede)[1]))

    def test_demonstracao_completa(self):
        _, alertas = rodar(demo.montar(), demo.APARELHOS)
        self.assertEqual(self.nomes(alertas), {
            "Varredura da rede", "Varredura de portas", "Aparelho desconhecido",
            "Envio grande", "Sem criptografia", "Porta incomum"})
        self.assertEqual(alertas[0]["gravidade"], "alto")


class InteligenciaArtificial(unittest.TestCase):
    fatos = {"alertas": [{"numero": 1}]}
    boa = {"resumo": "Tudo calmo.", "destaques": [],
           "explicacoes": [{"numero": 1, "causa_provavel": "a", "o_que_fazer": "b"},
                           {"numero": 99, "causa_provavel": "inventado", "o_que_fazer": "x"}]}

    def test_descarta_alerta_inventado(self):
        with patch.object(ia, "conversar", return_value=json.dumps(self.boa)):
            analise, erro = ia.analisar(self.fatos)
        self.assertIsNone(erro)
        self.assertEqual(list(analise["explicacoes"]), [1])

    def test_tenta_de_novo_se_vier_torto(self):
        with patch.object(ia, "conversar", side_effect=["não é json", json.dumps(self.boa)]):
            self.assertEqual(ia.analisar(self.fatos)[0]["resumo"], "Tudo calmo.")

    def test_ollama_fechado_nao_derruba(self):
        with patch.object(ia, "conversar", side_effect=ConnectionError("fechado")):
            analise, erro = ia.analisar(self.fatos)
        self.assertIsNone(analise)
        self.assertIn("fechado", erro)

    def test_relatorio_nao_executa_codigo_da_rede(self):
        rede = [Ether() / IP(src=demo.PC, dst=demo.ROTEADOR) / UDP(sport=4000, dport=53)
                / DNS(qd=DNSQR(qname="<script>alert(1)</script>.example.com"))]
        coleta, alertas = rodar(rede)
        fatos = relatorio.montar_fatos(coleta, alertas, {}, demo.ProgramasDeMentira(), 1)
        pagina = relatorio.montar_html(fatos, None, "teste")
        self.assertNotIn("<script>", pagina)
        self.assertIn("&lt;script&gt;", pagina)


if __name__ == "__main__":
    unittest.main()
