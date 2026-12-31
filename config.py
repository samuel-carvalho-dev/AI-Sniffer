"""Ajustes do programa. Mude os valores aqui, sem mexer no resto."""

from pathlib import Path

PASTA = Path(__file__).parent

# Captura
INTERFACE = "Ethernet"   # o nome que aparece no Wireshark
SEGUNDOS = 60            # quanto tempo observar a rede

# IA (roda no seu PC, pelo Ollama)
IA = "gemma4:12b"

# Limites das vigias: acima deles, o programa avisa
LIMITE_IPS_PROCURADOS = 10     # aparelhos diferentes procurados por ARP
LIMITE_PORTAS_TESTADAS = 15    # portas diferentes testadas em um mesmo aparelho
LIMITE_ENVIO_MB = 20           # quanto o PC mandou para um único endereço
LIMITE_NOMES_ESTRANHOS = 5     # nomes compridos e aleatórios no mesmo domínio
LIMITE_NOMES_INEXISTENTES = 15 # sites procurados que não existem

# Arquivos com dados da sua casa (ficam fora do GitHub, pelo .gitignore)
ARQUIVO_APARELHOS = PASTA / "aparelhos.json"
PASTA_RELATORIOS = PASTA / "relatorios"
