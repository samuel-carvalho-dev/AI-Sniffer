"""Lê cada pacote e diz o que ele é. Aqui mora a função tipo(), da primeira versão."""

import ipaddress

from scapy.all import ARP, DNS, IP, TCP, UDP, IPv6

REDES_LOCAIS = [
    ipaddress.ip_network(rede)
    for rede in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
        "127.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32",
        "fe80::/10", "fc00::/7", "ff00::/8", "::1/128",
    )
]
# mDNS, LLMNR, NetBIOS, SSDP e DHCP: aparelhos se anunciando dentro de casa
PORTAS_LOCAIS = {5353, 5355, 137, 138, 1900, 67, 68, 546, 547}


def usa_porta(pacote, camada, porta):
    return pacote.haslayer(camada) and porta in (pacote[camada].sport, pacote[camada].dport)


def tipo(pacote):
    """Devolve Rede local, DNS, Web, Web sem cadeado ou Outro."""
    if pacote.haslayer(ARP):
        return "Rede local"
    if pacote.haslayer(UDP) and (pacote[UDP].dport in PORTAS_LOCAIS or pacote[UDP].sport in PORTAS_LOCAIS):
        return "Rede local"
    if usa_porta(pacote, UDP, 53) or usa_porta(pacote, TCP, 53):
        return "DNS"
    if usa_porta(pacote, TCP, 443) or usa_porta(pacote, UDP, 443):
        return "Web"
    if usa_porta(pacote, TCP, 80):
        return "Web sem cadeado"
    return "Outro"


def enderecos(pacote):
    """Devolve (origem, destino), em IPv4 ou IPv6. Sem IP, devolve (None, None)."""
    for camada in (IP, IPv6):
        if pacote.haslayer(camada):
            return pacote[camada].src, pacote[camada].dst
    return None, None


def eh_local(ip, prefixos=()):
    """O endereço é de dentro de casa? prefixos são as redes IPv6 do próprio PC."""
    endereco = ipaddress.ip_address(ip)
    redes = REDES_LOCAIS + list(prefixos)
    return any(endereco.version == rede.version and endereco in rede for rede in redes)


def limpar(texto, tamanho=120):
    """Tira caracteres invisíveis e corta textos longos que vieram da rede."""
    if isinstance(texto, bytes):
        texto = texto.decode("utf-8", errors="replace")
    return "".join(letra for letra in texto if letra.isprintable())[:tamanho]


def site_do_https(dados):
    """Acha o nome do site no começo de uma conexão HTTPS (SNI).

    O conteúdo vai criptografado, mas o primeiro pacote costuma dizer com qual
    site o PC quer falar. É assim que o programa vê sites mesmo quando o
    navegador usa DNS criptografado. Devolve None se não achar.
    """
    try:
        # 22 = mensagem de aperto de mão, 1 = "olá" do cliente (ClientHello)
        if dados[0] != 22 or dados[5] != 1:
            return None
        p = 43                                                 # pula versões e número aleatório
        p += 1 + dados[p]                                      # pula o número da sessão
        p += 2 + int.from_bytes(dados[p:p + 2], "big")         # pula a lista de cifras
        p += 1 + dados[p]                                      # pula a compressão
        p += 2                                                 # tamanho das extensões
        while p + 4 <= len(dados):
            codigo = int.from_bytes(dados[p:p + 2], "big")
            tamanho = int.from_bytes(dados[p + 2:p + 4], "big")
            if codigo == 0:                                    # 0 = server_name
                fim = p + 9 + int.from_bytes(dados[p + 7:p + 9], "big")
                if fim > len(dados):
                    return None                                # o nome ficou no pacote seguinte
                return limpar(dados[p + 9:fim]).lower() or None
            p += 4 + tamanho
    except IndexError:
        pass
    return None
