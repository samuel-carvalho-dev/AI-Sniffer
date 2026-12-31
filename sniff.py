"""Sniff da rede: captura, vigia, pede a explicação da IA e gera o relatório.

    py sniff.py                 observa a rede e abre o relatório
    py sniff.py --demo          usa tráfego inventado
    py sniff.py --cadastrar     guarda os aparelhos vistos no aparelhos.json
"""

import argparse
import ipaddress
import json
import socket
import webbrowser

import psutil
from scapy.all import conf, sniff

import config
import demonstracao
import ia
import relatorio
from coleta import Coleta
from programas import Programas
from vigias import vigiar


def ler_opcoes():
    opcoes = argparse.ArgumentParser(description="Observa a rede do seu PC e explica o que aconteceu.")
    opcoes.add_argument("--tempo", type=int, default=config.SEGUNDOS, help="segundos de captura")
    opcoes.add_argument("--interface", default=config.INTERFACE, help="nome da conexão, igual ao Wireshark")
    opcoes.add_argument("--demo", action="store_true", help="usa tráfego inventado")
    opcoes.add_argument("--sem-ia", action="store_true", help="gera o relatório só com as regras")
    opcoes.add_argument("--perguntar", action="store_true", help="conversa com a IA no fim")
    opcoes.add_argument("--cadastrar", action="store_true", help="guarda os aparelhos vistos na sua lista")
    opcoes.add_argument("--nao-abrir", action="store_true", help="não abre o relatório no navegador")
    return opcoes.parse_args()


def meus_enderecos():
    """Os IPs deste PC e as redes IPv6 dele, para saber o que é de dentro de casa."""
    ips, prefixos = set(), set()
    for enderecos in psutil.net_if_addrs().values():
        for item in enderecos:
            if item.family in (socket.AF_INET, socket.AF_INET6):
                ip = item.address.split("%")[0]
                ips.add(ip)
                if ":" in ip and ip != "::1":
                    prefixos.add(ipaddress.ip_network(f"{ip}/64", strict=False))
    return ips, prefixos


def ler_aparelhos():
    if not config.ARQUIVO_APARELHOS.exists():
        return {}
    try:
        lista = json.loads(config.ARQUIVO_APARELHOS.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as erro:
        raise SystemExit(f"O aparelhos.json tem um erro na linha {erro.lineno}. Confira as vírgulas e as aspas.")
    return {mac.lower().replace("-", ":"): nome for mac, nome in lista.items()}


def fabricante(mac):
    nome = conf.manufdb.lookup(mac)[1]
    return "Aparelho" if nome.lower() == mac.lower() else nome


def cadastrar(coleta, aparelhos):
    """Acrescenta os aparelhos vistos. Depois é só trocar os nomes no arquivo."""
    for mac, ips in coleta.ips_do_mac.items():
        if mac not in aparelhos and not ips & coleta.meus_ips:
            nome = coleta.nome_do_mac.get(mac) or fabricante(mac)
            aparelhos[mac] = f"{nome} ({sorted(ips)[0]})"
    texto = json.dumps(aparelhos, ensure_ascii=False, indent=2)
    config.ARQUIVO_APARELHOS.write_text(texto, encoding="utf-8")
    print("Lista salva em", config.ARQUIVO_APARELHOS)
    print("Abra o arquivo, apague quem você não reconhece e dê nomes melhores aos outros.")


def identificar(coleta, aparelhos):
    """Marca o roteador sozinho e anota a fabricante de quem não anunciou nome."""
    roteador = conf.route.route("0.0.0.0")[2]
    for mac in coleta.mac_dos_ips.get(roteador, ()):
        aparelhos.setdefault(mac, "Roteador")
    for mac in coleta.ips_do_mac:
        nome = fabricante(mac)
        if nome != "Aparelho":
            coleta.nome_do_mac.setdefault(mac, nome)


def capturar(opcoes):
    conexoes = psutil.net_if_addrs()
    if opcoes.interface not in conexoes:
        raise SystemExit(f"Não achei a conexão {opcoes.interface}. As deste PC são: " + ", ".join(conexoes))
    coleta = Coleta(*meus_enderecos())
    print(f"Observando {opcoes.interface} por {opcoes.tempo} segundos. Use Ctrl+C para parar antes.")
    with Programas() as programas:
        try:
            sniff(iface=opcoes.interface, timeout=opcoes.tempo, prn=coleta.anotar, store=False)
        except (OSError, RuntimeError) as erro:
            raise SystemExit(f"A captura falhou: {erro}\nConfira se o Npcap está instalado.")
    programas.nomear_servicos()
    return coleta, programas


def main():
    opcoes = ler_opcoes()
    if opcoes.demo:
        print("Demonstração com tráfego inventado.")
        coleta, programas = Coleta({demonstracao.PC}), demonstracao.ProgramasDeMentira()
        aparelhos = demonstracao.APARELHOS
        for pacote in demonstracao.pacotes():
            coleta.anotar(pacote)
        segundos = 60
    else:
        aparelhos = ler_aparelhos()
        coleta, programas = capturar(opcoes)
        segundos = round(coleta.duracao())
        identificar(coleta, aparelhos)
        if opcoes.cadastrar:
            cadastrar(coleta, aparelhos)

    alertas = vigiar(coleta, aparelhos, programas)
    fatos = relatorio.montar_fatos(coleta, alertas, aparelhos, programas, segundos)

    print(f"\n{coleta.pacotes} pacotes, {len(alertas)} alerta(s)")
    for item in alertas:
        print(f"  [{item['gravidade']}] {item['titulo']}")

    analise, aviso = None, "ela foi desligada com --sem-ia"
    if not opcoes.sem_ia:
        print("\nA IA está analisando...")
        analise, aviso = ia.analisar(fatos)
        print(analise["resumo"] if analise else f"Relatório sem IA: {aviso}.")

    pagina = relatorio.salvar(fatos, analise, aviso, opcoes.demo)
    print("\nRelatório:", pagina)
    if not opcoes.nao_abrir:
        webbrowser.open(pagina.as_uri())
    if opcoes.perguntar and not opcoes.sem_ia:
        ia.perguntas(fatos)


if __name__ == "__main__":
    main()
