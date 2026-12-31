"""As vigias. Cada uma olha a coleta e devolve uma lista de alertas.

Quem decide se há alerta é sempre esta parte, com regras fixas. A IA só explica.
"""

import math
from collections import Counter, defaultdict

import config

GRAVIDADES = ["info", "atenção", "alto"]
SERVICOS = {21: "FTP", 23: "Telnet", 80: "HTTP", 110: "POP3", 143: "IMAP"}
PORTAS_COMUNS = {53, 80, 123, 443, 853, 993, 995, 465, 587, 5222, 5228}


def alerta(vigia, gravidade, titulo, prova, dica):
    return {"vigia": vigia, "gravidade": gravidade, "titulo": titulo, "prova": prova, "dica": dica}


def quem(ip, coleta, aparelhos):
    """Troca o IP por um nome conhecido, quando houver."""
    if ip in coleta.meus_ips:
        return f"Este PC ({ip})"
    for mac in coleta.mac_dos_ips.get(ip, ()):
        if mac in aparelhos:
            return f"{aparelhos[mac]} ({ip})"
    return ip


def varredura_da_rede(coleta, aparelhos, programas):
    """Alguém procurando muitos aparelhos, um por um."""
    saida = []
    for ip, alvos in coleta.procurados.items():
        if len(alvos) > config.LIMITE_IPS_PROCURADOS:
            meu = ip in coleta.meus_ips
            saida.append(alerta(
                "Varredura da rede", "atenção" if meu else "alto",
                f"{quem(ip, coleta, aparelhos)} procurou {len(alvos)} aparelhos",
                f"Perguntas de ARP por {len(alvos)} IPs diferentes; o limite é {config.LIMITE_IPS_PROCURADOS}.",
                "Antivírus e programas de rede fazem isso. Se não foi você, descubra qual programa ou aparelho foi.",
            ))
    return saida


def varredura_de_portas(coleta, aparelhos, programas):
    """Alguém testando muitas portas de um aparelho, atrás de uma aberta."""
    saida = []
    for (origem, alvo), portas in coleta.portas_testadas.items():
        if len(portas) > config.LIMITE_PORTAS_TESTADAS:
            saida.append(alerta(
                "Varredura de portas", "alto",
                f"{quem(origem, coleta, aparelhos)} testou {len(portas)} portas. Alvo: {quem(alvo, coleta, aparelhos)}",
                f"Pedidos de conexão em {len(portas)} portas diferentes; o limite é {config.LIMITE_PORTAS_TESTADAS}.",
                "Se não foi um teste seu, desconecte o aparelho de origem até entender o motivo.",
            ))
    return saida


def aparelho_desconhecido(coleta, aparelhos, programas):
    """Junta em um só alerta quem não está no aparelhos.json."""
    linhas = []
    for mac, ips in coleta.ips_do_mac.items():
        if mac in aparelhos or ips & coleta.meus_ips:
            continue
        nome = coleta.nome_do_mac.get(mac, "sem identificação")
        # O segundo dígito 2, 6, A ou E indica MAC sorteado, comum em celulares
        if mac[1].lower() in "26ae":
            nome = "MAC sorteado, comum em celulares"
        linhas.append(f"{', '.join(sorted(ips))} · {nome} · MAC {mac}")
    if not linhas:
        return []
    titulo = "1 aparelho fora da sua lista" if len(linhas) == 1 else f"{len(linhas)} aparelhos fora da sua lista"
    return [alerta(
        "Aparelho desconhecido", "atenção", titulo, "\n".join(sorted(linhas)),
        "Confira o MAC em cada aparelho ou no roteador. Os seus, guarde com py sniff.py --cadastrar. "
        "Se algum não for seu, troque a senha do Wi-Fi.",
    )]


def dono_duplicado(coleta, aparelhos, programas):
    """Dois aparelhos dizendo ser donos do mesmo IP (sinal de ARP spoofing)."""
    saida = []
    for ip, macs in coleta.mac_dos_ips.items():
        if len(macs) > 1:
            saida.append(alerta(
                "IP com dois donos", "alto",
                f"{len(macs)} aparelhos dizem ser o {ip}",
                "MACs vistos: " + ", ".join(sorted(macs)) + ".",
                "Pode ser só conflito de IP. Se for o IP do roteador, alguém pode estar tentando ficar no meio da conexão.",
            ))
    return saida


def sem_cadeado(coleta, aparelhos, programas):
    """Dados saindo sem criptografia."""
    saida = []
    for porta in sorted({porta for _, porta in coleta.sem_criptografia}):
        lugares = sorted({s for (_, p), sites in coleta.sem_criptografia.items() if p == porta for s in sites})
        saida.append(alerta(
            "Sem criptografia", "info" if porta == 80 else "alto",
            f"Dados enviados por {SERVICOS[porta]}, sem criptografia",
            f"{len(lugares)} destino(s): " + ", ".join(lugares[:5]) + ".",
            "Não digite senha nesses endereços: quem estiver no caminho consegue ler.",
        ))
    return saida


def bagunca(texto):
    """Mede o quanto o texto parece aleatório (entropia de Shannon)."""
    contas = Counter(texto).values()
    return -sum(n / len(texto) * math.log2(n / len(texto)) for n in contas)


def dns_estranho(coleta, aparelhos, programas):
    """Nomes compridos e aleatórios, ou muitos sites que não existem."""
    saida = []
    grupos = defaultdict(set)
    for site in coleta.sites:
        partes = site.split(".")
        if len(partes) >= 3 and len(partes[0]) >= 30 and bagunca(partes[0]) > 3.5:
            grupos[".".join(partes[-2:])].add(site)
    for dominio, nomes in grupos.items():
        if len(nomes) > config.LIMITE_NOMES_ESTRANHOS:
            saida.append(alerta(
                "DNS estranho", "alto",
                f"{len(nomes)} nomes compridos e aleatórios em {dominio}",
                f"Exemplo: {sorted(nomes)[0]}.",
                "Dados podem estar sendo escondidos dentro do DNS. Alguns antivírus e CDNs também fazem isso.",
            ))
    if len(coleta.nomes_inexistentes) > config.LIMITE_NOMES_INEXISTENTES:
        saida.append(alerta(
            "DNS estranho", "atenção",
            f"{len(coleta.nomes_inexistentes)} sites procurados não existem",
            "Exemplos: " + ", ".join(sorted(coleta.nomes_inexistentes)[:3]) + ".",
            "Alguns vírus testam nomes ao acaso. Um programa mal configurado também causa isso.",
        ))
    return saida


def envio_grande(coleta, aparelhos, programas):
    """O PC mandou muitos dados para um lugar só."""
    saida = []
    for ip, total in coleta.enviado.items():
        megas = total / 1_000_000
        if megas > config.LIMITE_ENVIO_MB:
            protocolo, _, porta = coleta.conversas[ip]
            saida.append(alerta(
                "Envio grande", "atenção",
                f"O PC enviou {megas:.0f} MB para {coleta.nomes_do_ip.get(ip, ip)}",
                f"Programa: {programas.de(protocolo, porta)}. Limite: {config.LIMITE_ENVIO_MB} MB.",
                "Normal em backup, live ou chamada de vídeo. Se não era nada disso, investigue o programa.",
            ))
    return saida


def porta_incomum(coleta, aparelhos, programas):
    """Conversas fora das portas comuns: um alerta para programas, outro para o que não tem dono."""
    grupos = defaultdict(list)
    for ip, (protocolo, porta_la, porta_ca) in coleta.conversas.items():
        if porta_la not in PORTAS_COMUNS:
            grupos[programas.de(protocolo, porta_ca)].append(f"{protocolo} {porta_la}")
    saida = []
    sem_dono = grupos.pop("não identificado", None)
    if sem_dono:
        saida.append(alerta(
            "Porta incomum", "atenção",
            f"{len(sem_dono)} conversa(s) em porta incomum sem programa identificado",
            "Portas: " + ", ".join(sorted(set(sem_dono))[:8]) + ".",
            "Rode de novo com o gerenciador de tarefas aberto e veja qual programa está usando a rede.",
        ))
    if grupos:
        linhas = [f"{programa} · {', '.join(sorted(set(portas))[:4])}" for programa, portas in sorted(grupos.items())]
        saida.append(alerta(
            "Porta incomum", "info",
            f"Portas incomuns usadas por {len(grupos)} programa(s)",
            "\n".join(linhas),
            "Jogos, chamadas de voz e VPN fazem isso. Confira só se não reconhecer algum programa.",
        ))
    return saida


VIGIAS = [
    varredura_da_rede, varredura_de_portas, dono_duplicado, aparelho_desconhecido,
    dns_estranho, sem_cadeado, envio_grande, porta_incomum,
]


def vigiar(coleta, aparelhos, programas):
    """Roda todas as vigias. O mais grave vem primeiro, e cada alerta ganha um número."""
    alertas = [a for vigia in VIGIAS for a in vigia(coleta, aparelhos, programas)]
    alertas.sort(key=lambda a: -GRAVIDADES.index(a["gravidade"]))
    for numero, item in enumerate(alertas, start=1):
        item["numero"] = numero
    return alertas
