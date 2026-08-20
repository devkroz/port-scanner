#!/usr/bin/env python3
"""
PROJETO 02 - Scanner de Portas TCP
====================================
Scanner de portas multithreaded que identifica servicos rodando em um host.
Suporte a ranges de portas, timeout configuravel e deteccao de banner.
"""

import socket
import threading
import argparse
import json
from queue import Queue
from datetime import datetime


COMMON_PORTS = {
    20: "FTP-Dados", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt", 27017: "MongoDB",
    9200: "Elasticsearch", 11211: "Memcached",
}


class PortScanner:
    def __init__(self, host: str, timeout: float = 1.0, threads: int = 100):
        self.host = host
        self.timeout = timeout
        self.threads = threads
        self.queue = Queue()
        self.results = []
        self.lock = threading.Lock()
        self.scan_start = None
        self.scan_end = None

    def _resolve_host(self) -> str:
        try:
            ip = socket.gethostbyname(self.host)
            return ip
        except socket.gaierror:
            raise ValueError(f"Nao foi possivel resolver o host: {self.host}")

    def _grab_banner(self, port: int) -> str:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2)
            s.connect((self.host, port))
            try:
                s.send(b"HEAD / HTTP/1.0\r\n\r\n")
                banner = s.recv(1024).decode("utf-8", errors="replace").strip()
                if banner:
                    first_line = banner.split("\n")[0].strip()
                    s.close()
                    return first_line
            except Exception:
                pass
            s.close()
            return ""
        except Exception:
            return ""

    def _scan_port(self, port: int):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            result = s.connect_ex((self.host, port))
            if result == 0:
                banner = self._grab_banner(port)
                service = COMMON_PORTS.get(port, "desconhecido")
                with self.lock:
                    self.results.append({
                        "port": port,
                        "state": "aberta",
                        "service": service,
                        "banner": banner,
                    })
            s.close()
        except Exception:
            pass

    def _worker(self):
        while True:
            port = self.queue.get()
            if port is None:
                break
            self._scan_port(port)
            self.queue.task_done()

    def scan(self, start_port: int = 1, end_port: int = 1024) -> list:
        ip = self._resolve_host()
        print(f"\n[*] Iniciando scan em {self.host} ({ip})")
        print(f"[*] Portas: {start_port}-{end_port}")
        print(f"[*] Threads: {self.threads} | Timeout: {self.timeout}s")
        print("-" * 60)

        self.scan_start = datetime.now()

        for i in range(self.threads):
            t = threading.Thread(target=self._worker, daemon=True)
            t.start()

        for port in range(start_port, end_port + 1):
            self.queue.put(port)

        self.queue.join()

        for _ in range(self.threads):
            self.queue.put(None)

        self.scan_end = datetime.now()
        elapsed = (self.scan_end - self.scan_start).total_seconds()

        self.results.sort(key=lambda x: x["port"])

        print(f"\n[*] Scan concluido em {elapsed:.2f}s")
        print(f"[*] {len(self.results)} porta(s) aberta(s) encontrada(s)\n")

        return self.results

    def print_results(self):
        if not self.results:
            print("[*] Nenhuma porta aberta encontrada.\n")
            return

        print(f"{'PORTA':<10} {'ESTADO':<10} {'SERVICO':<20} {'BANNER'}")
        print("-" * 70)
        for r in self.results:
            banner = r["banner"][:40] if r["banner"] else "-"
            print(f"{r['port']:<10} {r['state']:<10} {r['service']:<20} {banner}")
        print()

    def to_json(self) -> str:
        data = {
            "host": self.host,
            "ip": self._resolve_host() if self.results else None,
            "scan_time": (self.scan_end - self.scan_start).total_seconds() if self.scan_end else 0,
            "open_ports": len(self.results),
            "results": self.results,
        }
        return json.dumps(data, indent=2, ensure_ascii=False)


def main():
    parser = argparse.ArgumentParser(description="Scanner de Portas TCP")
    parser.add_argument("host", help="Host ou IP para scanear")
    parser.add_argument("-p", "--ports", default="1-1024",
                        help="Range de portas (ex: 1-1000 ou 80,443,8080)")
    parser.add_argument("-t", "--timeout", type=float, default=1.0,
                        help="Timeout por porta em segundos")
    parser.add_argument("-T", "--threads", type=int, default=100,
                        help="Numero de threads")
    parser.add_argument("--json", action="store_true", help="Saida em JSON")
    args = parser.parse_args()

    ports_str = args.ports
    if "-" in ports_str:
        parts = ports_str.split("-")
        start_port, end_port = int(parts[0]), int(parts[1])
    elif "," in ports_str:
        port_list = [int(p) for p in ports_str.split(",")]
        start_port, end_port = min(port_list), max(port_list)
    else:
        start_port = end_port = int(ports_str)

    scanner = PortScanner(args.host, timeout=args.timeout, threads=args.threads)
    scanner.scan(start_port, end_port)

    if args.json:
        print(scanner.to_json())
    else:
        scanner.print_results()


if __name__ == "__main__":
    main()
