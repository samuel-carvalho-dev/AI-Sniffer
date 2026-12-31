from scapy.all import sniff, DNS, ARP, TCP, UDP, DNSQR
from collections import Counter
from collections import Counter, defaultdict
from ia import explicar

alvos = defaultdict(set)
contagem = Counter()
sites = Counter()
aparelhos = Counter()

conhecidos = {
    "192.168.15.1": "Roteador",
    "192.168.15.20": "TV",
    "192.168.15.89": "Meu PC",
}

def tipo(pacote):
    if pacote.haslayer(UDP) and pacote[UDP].dport == 5353:
        return "Rede local"
    elif pacote.haslayer(DNS):
        return "DNS"
    elif pacote.haslayer(ARP):
        return "Rede local"
    elif pacote.haslayer(TCP) and (pacote[TCP].sport == 443 or pacote[TCP].dport == 443):
        return "Web"
    elif pacote.haslayer(UDP) and (pacote[UDP].sport == 443 or pacote[UDP].dport == 443):
        return "Web"
    else:
        return "Outro"

def contar(pacote):
    contagem[tipo(pacote)] += 1
    if tipo(pacote) == "DNS" and pacote[DNS].qr == 0:
        nome = pacote[DNSQR].qname.decode()
        sites[nome] += 1
    if pacote.haslayer(ARP):
        aparelhos[pacote[ARP].psrc] += 1
        alvos[pacote[ARP].psrc].add(pacote[ARP].pdst)

sniff(iface="Ethernet", timeout=30, prn=contar)

for nome, quantidade in contagem.most_common():
    print(nome, quantidade)

print("Sites mais procurados:")
for nome, quantidade in sites.most_common(10):
    print(nome, quantidade)

print("Aparelhos que mais perguntam:")
for nome, quantidade in aparelhos.most_common(10):
    print(nome, quantidade)

print("IPs diferentes procurados:")
for nome, lista in alvos.items():
    print(nome, len(lista))
    if len(lista) > 10:
        print("AVISO: possível varredura de", nome)
    if nome not in conhecidos:
        print("AVISO: aparelho desconhecido:", nome)

nomes = {}
for ip, vezes in aparelhos.items():
    nomes[conhecidos.get(ip, ip)] = vezes
dados = f"Tipos: {contagem}\nSites: {sites}\nPerguntas ARP por aparelho: {nomes}"
total = sum(contagem.values())
dados = dados + f"\nTotal de pacotes: {total}"
print("A IA está analisando...")
texto = explicar(dados)
print(texto)
with open("relatorio.txt", "w", encoding="utf-8") as arquivo:
          arquivo.write(texto)
