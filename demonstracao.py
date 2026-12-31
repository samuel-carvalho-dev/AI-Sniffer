"""Tráfego inventado, para mostrar o programa sem expor a rede de ninguém.

Os pacotes são falsos, mas passam pelo mesmo caminho dos verdadeiros.
"""

from scapy.all import ARP, DNS, DNSQR, DNSRR, IP, TCP, UDP, Ether, Raw

PC, PC_MAC = "192.168.0.10", "00:00:5e:00:53:10"
ROTEADOR, ROTEADOR_MAC = "192.168.0.1", "00:00:5e:00:53:01"
TV, TV_MAC = "192.168.0.20", "00:00:5e:00:53:20"
INTRUSO, INTRUSO_MAC = "192.168.0.66", "02:00:5e:00:53:66"

APARELHOS = {ROTEADOR_MAC: "Roteador", TV_MAC: "TV da sala"}
# Faixas de IP reservadas para exemplos: não pertencem a ninguém
SITES = {
    "video.example.com": "203.0.113.10", "escola.example.org": "203.0.113.20",
    "jogos.example.net": "198.51.100.30", "backup.example.com": "198.51.100.40",
}


class ProgramasDeMentira:
    donos = {("TCP", 50010): "navegador.exe", ("TCP", 50020): "navegador.exe", ("TCP", 50030): "jogo.exe",
             ("TCP", 50040): "backup.exe", ("UDP", 57821): "Windows: iphlpsvc", ("TCP", 50080): "navegador.exe"}

    def de(self, protocolo, porta):
        return self.donos.get((protocolo, porta), "não identificado")


def arp(ip, mac, alvo):
    return Ether(src=mac) / ARP(op=1, psrc=ip, hwsrc=mac, pdst=alvo)


def ida(ip, camada, dados=b""):
    return Ether(src=PC_MAC, dst=ROTEADOR_MAC) / IP(src=PC, dst=ip) / camada / Raw(dados)


def volta(ip, camada, dados=b""):
    return Ether(src=ROTEADOR_MAC, dst=PC_MAC) / IP(src=ip, dst=PC) / camada / Raw(dados)


def pacotes():
    # Cada pacote é montado e lido de volta, como se viesse da placa de rede
    prontos = {}
    for pacote in montar():
        if id(pacote) not in prontos:
            prontos[id(pacote)] = (pacote, Ether(bytes(pacote)))
        yield prontos[id(pacote)][1]


def montar():
    cheio = b"x" * 1400
    for numero, (site, ip) in enumerate(SITES.items(), start=1):
        porta = 50000 + numero * 10
        for _ in range(5 - numero):
            yield Ether(src=PC_MAC) / IP(src=PC, dst=ROTEADOR) / UDP(sport=40000, dport=53) / DNS(qd=DNSQR(qname=site))
            yield Ether(src=ROTEADOR_MAC) / IP(src=ROTEADOR, dst=PC) / UDP(sport=53, dport=40000) / DNS(
                qr=1, qd=DNSQR(qname=site), an=DNSRR(rrname=site, rdata=ip))
        yield from [volta(ip, TCP(sport=443, dport=porta, flags="A"), cheio)] * (900 // numero)
        yield from [ida(ip, TCP(sport=porta, dport=443, flags="A"))] * 40
    # Um backup mandando muitos dados
    yield from [ida(SITES["backup.example.com"], TCP(sport=50040, dport=443, flags="A"), cheio)] * 17000
    # Conversa em porta incomum e uma página sem cadeado
    yield from [ida("198.51.100.77", UDP(sport=57821, dport=58629), b"x" * 100)] * 120
    yield ida("203.0.113.80", TCP(sport=50080, dport=80, flags="PA"), b"GET / HTTP/1.1\r\n\r\n")
    # Aparelhos de casa e um desconhecido procurando os outros e testando portas
    yield arp(ROTEADOR, ROTEADOR_MAC, PC)
    yield arp(PC, PC_MAC, ROTEADOR)
    for _ in range(6):
        yield arp(TV, TV_MAC, ROTEADOR)
    for final in range(2, 42):
        yield arp(INTRUSO, INTRUSO_MAC, f"192.168.0.{final}")
    for porta in range(20, 60):
        yield Ether(src=INTRUSO_MAC, dst=PC_MAC) / IP(src=INTRUSO, dst=PC) / TCP(sport=41000, dport=porta, flags="S")
