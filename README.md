# Sniff da rede

Um programa em Python que observa a rede do meu PC, avisa quando algo foge do normal e usa uma IA local para explicar o que aconteceu. No fim, ele gera um relatório que abre no navegador.

A IA roda no próprio computador, pelo Ollama. Nenhum dado da rede é enviado para a nuvem.

<!-- IMAGEM: rode py sniff.py --demo, tire um print do relatório e troque esta linha por ![Relatório](relatorio.png) -->

## O que ele mostra

- Quais sites o PC procurou, mesmo quando o navegador usa DNS criptografado.
- Qual programa é dono de cada conversa com a internet.
- Quais aparelhos apareceram na rede e quais não estão na lista de conhecidos.

## As vigias

| Vigia | O que chama atenção |
|---|---|
| Varredura da rede | Um aparelho procurando muitos outros, um por um |
| Varredura de portas | Um aparelho testando muitas portas de outro |
| IP com dois donos | Sinal de conflito de IP ou de ARP spoofing |
| Aparelho desconhecido | Um MAC fora da lista de conhecidos |
| DNS estranho | Nomes compridos e aleatórios, ou muitos sites que não existem |
| Sem criptografia | Dados enviados por HTTP, FTP, Telnet, POP3 ou IMAP |
| Envio grande | Muitos dados saindo para um endereço só |
| Porta incomum | Conversas fora das portas mais usadas, com o nome do programa |

Os limites ficam no `config.py`.

## Como funciona

```mermaid
flowchart LR
    A[Placa de rede] -->|Scapy| B[Coleta]
    P[Programas abertos] -->|psutil| C
    B --> C[Vigias em Python]
    C -->|resumo em JSON| D[IA local no Ollama]
    C --> E[Relatório em HTML]
    D -->|explicações| E
```

O Python conta os pacotes e decide o que é alerta. A IA recebe só o resumo e explica. Separei assim por três motivos:

- **Velocidade:** passam centenas de pacotes por segundo, e a IA não acompanharia.
- **Confiança:** a mesma captura gera sempre os mesmos alertas. Se a IA falar de um alerta que não existe, o programa descarta.
- **Segurança:** nomes de sites e aparelhos são escritos por terceiros e poderiam trazer ordens escondidas para a IA (*prompt injection*). Ela não executa nada nem muda a gravidade de um alerta.

Se o Ollama estiver fechado, o relatório sai do mesmo jeito, só com as regras.

## Como rodar

Você precisa do [Python](https://www.python.org/downloads/), do [Npcap](https://npcap.com/#download) (já vem com o Wireshark) e do [Ollama](https://ollama.com/download).

```
py -m pip install -r requirements.txt
ollama pull gemma4:12b
py sniff.py --demo
```

O `--demo` usa tráfego inventado, então dá para testar sem capturar nada. Para observar a sua rede:

```
py sniff.py --cadastrar
py sniff.py
```

| Opção | O que faz |
|---|---|
| `--tempo 120` | Muda os segundos de captura |
| `--interface "Wi-Fi"` | Escolhe a conexão, com o nome que aparece no Wireshark |
| `--cadastrar` | Guarda os aparelhos vistos no `aparelhos.json` |
| `--perguntar` | Conversa com a IA sobre a captura |
| `--sem-ia` | Gera o relatório só com as regras |

Use só na sua própria rede.

## Arquivos

| Arquivo | O que faz |
|---|---|
| `sniff.py` | Junta tudo e recebe as opções |
| `config.py` | Limites, modelo de IA e nome da conexão |
| `leitura.py` | Diz o tipo de cada pacote |
| `coleta.py` | Anota o que aconteceu na captura |
| `programas.py` | Liga cada porta ao programa dono dela |
| `vigias.py` | As regras que geram alertas |
| `ia.py` | Conversa com o modelo e confere a resposta |
| `relatorio.py` e `modelo.html` | Montam o relatório |
| `demonstracao.py` | Tráfego inventado |
| `testes/` | Testes automáticos: `py -m unittest discover testes` |
| `primeira-versao/` | O programa pequeno que deu origem a este |

## Limitações

- O PC só enxerga o próprio tráfego e o que é anunciado para a rede toda. O que os outros aparelhos acessam não aparece.
- Com uma VPN ligada, quase tudo aparece como uma conversa só.
- Alguns sites não são identificados, principalmente em conexões QUIC com DNS criptografado.
- Em downloads muito rápidos, alguns pacotes podem se perder.
- Um alerta é um motivo para olhar, não uma prova de ataque.

## Sobre o projeto

Feito por [Samuel Carvalho](https://github.com/samuel-carvalho-dev), estudante de Ciência da Computação. Escrevi a primeira versão aprendendo Python e redes, com o Claude como tutor. Esta versão maior foi construída com o Claude a partir dela.
