"""Junta tudo o que aconteceu na captura em um caderno só, a Coleta."""

import time
from collections import Counter, defaultdict

from scapy.all import ARP, DHCP, DNS, DNSQR, TCP, UDP, Ether, Raw

from leitura import eh_local, enderecos, limpar, site_do_https, tipo

SYN, ACK = 0x02, 0x10


class Coleta:
    """Um caderno de anotações. Cada pacote que chega passa por anotar()."""

    def __init__(self, meus_ips=(), prefixos=()):
        self.meus_ips = set(meus_ips)
        self.prefixos = list(prefixos)
        self.inicio = time.time()

        self.pacotes = 0
        self.ignorados = 0                   # pacotes defeituosos, que não deu para ler
        self.bytes = 0
        self.tipos = Counter()

        self.sites = Counter()               # site: quantas vezes foi procurado ou aberto
        self.nomes_do_ip = {}                # IP: nome do site
        self.nomes_inexistentes = set()

        self.enviado = Counter()             # IP de fora: bytes que o PC mandou
        self.recebido = Counter()            # IP de fora: bytes que o PC recebeu
        self.conversas = {}                  # IP de fora: (protocolo, porta de lá, porta de cá)

        self.mac_dos_ips = defaultdict(set)  # IP: MACs que disseram ser donos dele
        self.ips_do_mac = defaultdict(set)   # MAC: IPs que ele usou
        self.nome_do_mac = {}                # MAC: nome que o aparelho anunciou
        self.procurados = defaultdict(set)   # IP: IPs que ele procurou por ARP
        self.portas_testadas = defaultdict(set)  # (quem, alvo): portas
        self.sem_criptografia = defaultdict(set)  # (destino, porta): sites

    def duracao(self):
        return time.time() - self.inicio

    def anotar(self, pacote):
        try:
            self.ler(pacote)
        except (AttributeError, IndexError, TypeError, ValueError):
            self.ignorados += 1              # um pacote torto não pode parar a captura

    def ler(self, pacote):
        qual = tipo(pacote)
        tamanho = pacote.wirelen or len(pacote)
        self.pacotes += 1
        self.bytes += tamanho
        self.tipos[qual] += 1

        if pacote.haslayer(ARP):
            self.anotar_arp(pacote)
        if qual == "DNS" and pacote.haslayer(DNS):
            self.anotar_dns(pacote[DNS])
        if pacote.haslayer(DHCP):
            self.anotar_dhcp(pacote)

        origem, destino = enderecos(pacote)
        if origem:
            self.anotar_conversa(pacote, origem, destino, tamanho)

    def anotar_arp(self, pacote):
        arp = pacote[ARP]
        if arp.psrc == "0.0.0.0":        # aparelho ainda sem IP, só testando
            return
        self.mac_dos_ips[arp.psrc].add(arp.hwsrc)
        self.ips_do_mac[arp.hwsrc].add(arp.psrc)
        if arp.op == 1 and arp.psrc != arp.pdst:   # op 1 = pergunta
            self.procurados[arp.psrc].add(arp.pdst)

    def anotar_dns(self, dns):
        if not dns.qd:
            return
        nome = limpar(dns.qd[0].qname).rstrip(".").lower()
        if dns.qr == 0:
            if not nome.endswith(".arpa"):         # .arpa é a consulta ao contrário
                self.sites[nome] += 1
            return
        if dns.rcode == 3:                         # 3 = esse nome não existe
            self.nomes_inexistentes.add(nome)
        for item in dns.an or []:
            if item.type in (1, 28):               # IPv4 e IPv6
                self.nomes_do_ip[str(item.rdata)] = nome

    def anotar_dhcp(self, pacote):
        for opcao in pacote[DHCP].options:
            if isinstance(opcao, tuple) and opcao[0] == "hostname" and pacote.haslayer(Ether):
                self.nome_do_mac[pacote[Ether].src] = limpar(opcao[1], 40)

    def anotar_conversa(self, pacote, origem, destino, tamanho):
        camada = TCP if pacote.haslayer(TCP) else UDP if pacote.haslayer(UDP) else None
        if camada is None:
            return
        protocolo = "TCP" if camada is TCP else "UDP"
        parte = pacote[camada]

        # Pedido de conexão novo: SYN ligado e ACK desligado
        if camada is TCP and int(parte.flags) & SYN and not int(parte.flags) & ACK:
            if eh_local(origem, self.prefixos) and eh_local(destino, self.prefixos):
                self.portas_testadas[(origem, destino)].add(parte.dport)

        if origem in self.meus_ips and not eh_local(destino, self.prefixos):
            self.enviado[destino] += tamanho
            self.conversas[destino] = (protocolo, parte.dport, parte.sport)
            if camada is TCP and pacote.haslayer(Raw):
                self.anotar_conteudo(bytes(pacote[Raw].load), destino, parte.dport)
        elif destino in self.meus_ips and not eh_local(origem, self.prefixos):
            self.recebido[origem] += tamanho
            self.conversas.setdefault(origem, (protocolo, parte.sport, parte.dport))

    def anotar_conteudo(self, dados, destino, porta):
        if porta == 443:
            site = site_do_https(dados)
            if site:
                self.sites[site] += 1
                self.nomes_do_ip[destino] = site
        elif porta in (21, 23, 80, 110, 143):
            self.sem_criptografia[(destino, porta)].add(self.nomes_do_ip.get(destino, destino))
