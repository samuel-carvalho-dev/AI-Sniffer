"""Descobre qual programa é dono de cada conversa.

É o mesmo caminho feito à mão com netstat e tasklist: porta, PID, programa.
"""

import threading

import psutil


class Programas:
    """Olha as portas abertas de tempos em tempos, enquanto a captura roda."""

    def __init__(self, intervalo=2):
        self.intervalo = intervalo
        self.dono = {}                       # (protocolo, porta de cá): PID
        self.nomes = {}                      # PID: nome do programa
        self.parar = threading.Event()
        self.tarefa = threading.Thread(target=self.vigiar, daemon=True)

    def __enter__(self):
        self.tarefa.start()
        return self

    def __exit__(self, *erro):
        self.parar.set()
        self.tarefa.join(timeout=10)

    def vigiar(self):
        while True:
            self.olhar()
            if self.parar.wait(self.intervalo):
                return

    def olhar(self):
        for protocolo in ("TCP", "UDP"):
            try:
                conexoes = psutil.net_connections(kind=protocolo.lower())
            except (psutil.Error, OSError):
                continue
            for conexao in conexoes:
                if conexao.laddr and conexao.pid:
                    self.dono[(protocolo, conexao.laddr.port)] = conexao.pid
                    self.guardar_nome(conexao.pid)

    def guardar_nome(self, pid):
        if pid in self.nomes:
            return
        try:
            self.nomes[pid] = psutil.Process(pid).name()
        except psutil.Error:
            self.nomes[pid] = "programa do sistema"

    def nomear_servicos(self):
        """Troca svchost.exe pelo nome do serviço do Windows que está dentro dele."""
        if not hasattr(psutil, "win_service_iter"):
            return
        servicos = {}
        for servico in psutil.win_service_iter():
            try:
                pid = servico.pid()
            except (psutil.Error, OSError):
                continue
            if pid:
                servicos.setdefault(pid, []).append(servico.name())
        for pid, nome in self.nomes.items():
            if nome.lower() == "svchost.exe" and pid in servicos:
                self.nomes[pid] = "Windows: " + ", ".join(servicos[pid][:3])

    def de(self, protocolo, porta):
        return self.nomes.get(self.dono.get((protocolo, porta)), "não identificado")
