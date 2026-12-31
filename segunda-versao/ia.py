from ollama import chat

def explicar(dados):
    regras = """Você é um especialista em redes explicando para um iniciante.
        Regras:
        1. Use só os dados abaixo. Não adivinhe.
        2. Se não souber, diga que não sabe.
        3. Chame os aparelhos pelo nome que aparece nos dados.
        4. Cite os números dos dados quando falar de quantidade.
        5. Use palavras simples e explique termos técnicos.
        6. Se algo parecer estranho, diga o que é e por quê, se nada parecer estranho apenas diga da sua maneira que está tudo bem e por que está.
        7. Não faça contas, use somente os números prontos.
        """
    pergunta = regras + "Explique em 5 frases simples o que aconteceu na minha rede:\n" + dados
    resposta = chat(model="gemma4:12b", messages=[{"role": "user", "content": pergunta}], think=False)
    return resposta.message.content
