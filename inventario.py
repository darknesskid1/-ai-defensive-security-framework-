"""Leitura offline de inventários Nmap e exercício de observação em loopback."""
import hashlib
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from ipaddress import ip_address
from pathlib import Path
import re
from threading import Thread
from xml.etree import ElementTree as ET


def read_inventory(path):
    limit = 8 * 1024 * 1024
    with Path(path).open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("XML excede 8 MiB.")
    # Restrict input to UTF-8 before checking declarations; ordinary Nmap
    # output may include an empty <!DOCTYPE nmaprun>.
    xml = data.decode("utf-8-sig")
    if "\x00" in xml or re.search(r"<!ENTITY|<!DOCTYPE(?!\s+nmaprun\s*>)", xml, re.I):
        raise ValueError("Declaração XML não suportada.")
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        raise ValueError(f"XML inválido: {exc}") from exc
    if root.tag != "nmaprun":
        raise ValueError("Esperado um documento nmaprun.")

    ports = []
    warnings = []
    for index, host in enumerate(root.findall("host"), 1):
        addresses = []
        for addr in host.findall("address"):
            if addr.get("addrtype") in {"ipv4", "ipv6"}:
                try:
                    addresses.append(str(ip_address(addr.get("addr", ""))))
                except ValueError:
                    warnings.append(f"Host {index}: endereço inválido.")
        if not addresses:
            warnings.append(f"Host {index}: sem endereço IP válido.")
        for port in host.findall("./ports/port"):
            number = port.get("portid", "")
            protocol = port.get("protocol")
            if not re.fullmatch(r"[0-9]{1,5}", number) or int(number) > 65535 or protocol not in {"tcp", "udp", "sctp"}:
                warnings.append(f"Host {index}: identificação de porta inválida ou protocolo sem suporte.")
                continue
            state = port.find("state")
            service = port.find("service")
            status = state.get("state", "unknown") if state is not None else "unknown"
            name = service.get("name", "unknown") if service is not None else "unknown"
            if status not in {"open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered"}:
                status = "unknown"
            if not re.fullmatch(r"[A-Za-z0-9_.+/-]{1,80}", name):
                name = "unknown"
            priority = "inventário"
            advice = ""
            if status == "open" and name in {"telnet", "ftp"}:
                priority = "revisar primeiro"
                advice = "Confirme o protocolo real, a necessidade de uso e a proteção do transporte."
            elif status == "open" and name in {"ssh", "ms-wbt-server", "vnc"}:
                priority = "revisar acesso"
                advice = "Confira origens permitidas, autenticação e registros de acesso."
            ports.append({"host": index, "enderecos": addresses, "porta": int(number),
                          "protocolo": protocol, "estado": status, "servico": name,
                          "prioridade": priority, "orientacao": advice})
    finish = root.find("./runstats/finished")
    complete = finish is not None and finish.get("exit") == "success"
    if not complete:
        warnings.append("O XML não confirma conclusão bem-sucedida da coleta.")
    return {"sha256": hashlib.sha256(data).hexdigest(), "coleta_concluida": complete,
            "hosts": len(root.findall("host")), "portas": ports, "avisos": warnings}


def observe_fixture(policy):
    class Handler(BaseHTTPRequestHandler):
        def do_HEAD(self):
            self.send_response(200)
            if policy:
                self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.timeout = 3
        worker = Thread(target=server.handle_request, daemon=True)
        worker.start()
        conn = HTTPConnection(*server.server_address, timeout=3)
        try:
            conn.request("HEAD", "/")
            response = conn.getresponse()
            return {"http": response.status, "nosniff": response.getheader("X-Content-Type-Options") == "nosniff"}
        finally:
            conn.close()
            worker.join(4)


def run_exercise():
    before = observe_fixture(False)
    after = observe_fixture(True)
    passed = before == {"http": 200, "nosniff": False} and after == {"http": 200, "nosniff": True}
    return {"antes": before, "depois": after, "aprovado": passed}
