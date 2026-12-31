"""Monta os fatos da captura e o relatório em HTML."""

import json
from datetime import datetime
from html import escape
from string import Template

import config

SITUACAO = {
    "alto": ("Precisa de atenção agora", "critico"),
    "atenção": ("Vale conferir", "aviso"),
    "info": ("Nada preocupante", "bom"),
}
COR = {"alto": "critico", "atenção": "aviso", "info": "neutro"}
ICONE = {"alto": "▲", "atenção": "●", "info": "i"}


def tamanho(total):
    if total < 1000:
        return f"{total} B"
    for unidade in ("KB", "MB", "GB"):
        total /= 1000
        if total < 1000 or unidade == "GB":
            return f"{total:.1f} {unidade}".replace(".", ",")


def montar_fatos(coleta, alertas, aparelhos, programas, segundos):
    """Resume a coleta. É isto que vai para o relatório e para a IA."""
    destinos = []
    volume = coleta.enviado + coleta.recebido
    for ip, total in volume.most_common(12):
        protocolo, porta_la, porta_ca = coleta.conversas[ip]
        destinos.append({
            "destino": coleta.nomes_do_ip.get(ip, ip), "ip": ip,
            "programa": programas.de(protocolo, porta_ca),
            "porta": f"{protocolo} {porta_la}",
            "enviado": tamanho(coleta.enviado[ip]), "recebido": tamanho(coleta.recebido[ip]),
        })
    vistos = []
    for mac, ips in coleta.ips_do_mac.items():
        meu = bool(ips & coleta.meus_ips)
        vistos.append({
            "nome": "Este PC" if meu else aparelhos.get(mac) or coleta.nome_do_mac.get(mac, "desconhecido"),
            "ip": ", ".join(sorted(ips)), "mac": mac, "conhecido": meu or mac in aparelhos,
        })
    return {
        "duracao_segundos": segundos,
        "pacotes": coleta.pacotes,
        "pacotes_ignorados": coleta.ignorados,
        "volume": tamanho(coleta.bytes),
        "pacotes_por_tipo": dict(coleta.tipos.most_common()),
        "sites": dict(coleta.sites.most_common(15)),
        "destinos": destinos,
        "aparelhos": vistos,
        "alertas": alertas,
    }


def barras(valores):
    """Barras horizontais, com o número no fim de cada uma."""
    if not valores:
        return "<p class='vazio'>Nada apareceu nesta captura.</p>"
    maior = max(valores.values())
    linhas = []
    for nome, valor in valores.items():
        numero = f"{valor:,}".replace(",", ".")
        linhas.append(
            f"<div class='linha' title='{escape(nome, quote=True)}: {numero}'><span class='nome'>{escape(nome)}</span>"
            f"<span class='trilho'><span class='barra' style='width:{max(valor / maior * 74, 0.5):.1f}%'></span>"
            f"<span class='valor'>{numero}</span></span></div>")
    return "".join(linhas)


def tabela(colunas, linhas):
    if not linhas:
        return "<p class='vazio'>Nada apareceu nesta captura.</p>"
    topo = "".join(f"<th>{escape(c)}</th>" for c in colunas)
    corpo = "".join("<tr>" + "".join(f"<td>{escape(str(v))}</td>" for v in linha) + "</tr>" for linha in linhas)
    return f"<div class='rolagem'><table><thead><tr>{topo}</tr></thead><tbody>{corpo}</tbody></table></div>"


def cartao_de_alerta(item, analise):
    explicacao = (analise or {}).get("explicacoes", {}).get(item["numero"])
    if explicacao:
        texto = (f"<p><b>Causa provável:</b> {escape(explicacao['causa'])}</p>"
                 f"<p><b>O que fazer:</b> {escape(explicacao['fazer'])}</p>")
    else:
        texto = f"<p><b>O que fazer:</b> {escape(item['dica'])}</p>"
    return (f"<article class='alerta {COR[item['gravidade']]}'><p class='selo'><span class='icone'>"
            f"{ICONE[item['gravidade']]}</span>{escape(item['gravidade'])} · {escape(item['vigia'])}</p>"
            f"<h3>{escape(item['titulo'])}</h3><p class='prova'>{escape(item['prova'])}</p>{texto}</article>")


def montar_html(fatos, analise, aviso_ia, demonstracao=False):
    alertas = fatos["alertas"]
    titulo, cor = SITUACAO[alertas[0]["gravidade"]] if alertas else ("Nenhum alerta", "bom")
    if analise:
        parte_ia = f"<p>{escape(analise['resumo'])}</p>"
        if analise["destaques"]:
            parte_ia += "<ul>" + "".join(f"<li>{escape(d)}</li>" for d in analise["destaques"]) + "</ul>"
        parte_ia += f"<p class='nota'>Texto escrito pelo modelo {escape(config.IA)}, no próprio PC. A IA pode errar: confira com as tabelas.</p>"
    else:
        parte_ia = f"<p class='vazio'>Sem análise da IA: {escape(aviso_ia)}. Os alertas abaixo vêm das regras em Python.</p>"
    pendentes = [a for a in alertas if a["gravidade"] != "info"]
    if pendentes:
        acoes = "<ol>" + "".join(
            f"<li><b>{escape(a['titulo'])}.</b> {escape(a['dica'])}</li>" for a in pendentes) + "</ol>"
    else:
        acoes = "<p>Nada precisa ser feito agora.</p>"
    desconhecidos = sum(not a["conhecido"] for a in fatos["aparelhos"])
    return MODELO.substitute(
        faixa="<p class='demo'>Demonstração com dados inventados</p>" if demonstracao else "",
        data=datetime.now().strftime("%d/%m/%Y às %H:%M"),
        duracao=fatos["duracao_segundos"], situacao=titulo, cor=cor,
        pacotes=f"{fatos['pacotes']:,}".replace(",", "."), volume=fatos["volume"],
        aparelhos=len(fatos["aparelhos"]), desconhecidos=desconhecidos, alertas=len(alertas),
        ia=parte_ia, acoes=acoes,
        lista_alertas="".join(cartao_de_alerta(a, analise) for a in alertas)
        or "<p class='vazio'>Nenhuma vigia encontrou nada fora do normal.</p>",
        tipos=barras(fatos["pacotes_por_tipo"]), sites=barras(fatos["sites"]),
        tabela_destinos=tabela(
            ["Destino", "Programa", "Porta", "Enviado", "Recebido"],
            [(d["destino"], d["programa"], d["porta"], d["enviado"], d["recebido"]) for d in fatos["destinos"]]),
        tabela_aparelhos=tabela(
            ["Aparelho", "IP", "MAC", "Na sua lista?"],
            [(a["nome"], a["ip"], a["mac"], "Sim" if a["conhecido"] else "Não") for a in fatos["aparelhos"]]),
    )


def salvar(fatos, analise, aviso_ia, demonstracao=False):
    """Grava o relatório em HTML e os fatos em JSON, com a data no nome."""
    config.PASTA_RELATORIOS.mkdir(exist_ok=True)
    nome = "demonstracao" if demonstracao else datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    pagina = config.PASTA_RELATORIOS / f"{nome}.html"
    pagina.write_text(montar_html(fatos, analise, aviso_ia, demonstracao), encoding="utf-8")
    dados = {"fatos": fatos, "analise": analise}
    pagina.with_suffix(".json").write_text(json.dumps(dados, ensure_ascii=False, indent=2), encoding="utf-8")
    return pagina


MODELO = Template((config.PASTA / "modelo.html").read_text(encoding="utf-8"))
