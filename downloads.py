"""Read-only download triage. No execution or extraction of the input."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from urllib import error, request

LIMIT = 512 * 1024 * 1024
CHUNK = 64 * 1024
RESPONSE_LIMIT = 2 * 1024 * 1024
DIGEST = re.compile(r"[0-9a-f]{64}", re.ASCII)
VT = "https://www.virustotal.com/api/v3/files/"
EXTENSIONS = {
    "windows_pe": {"exe", "dll", "sys", "ocx", "scr", "cpl"},
    "zip": {"zip", "jar", "apk", "docx", "xlsx", "pptx", "whl", "epub", "odt", "ods"},
    "pdf": {"pdf"}, "gzip": {"gz", "tgz"}, "rar": {"rar"}, "7z": {"7z"},
    "elf": {"elf", "so", "bin", "o", "ko"},
}
VT_COUNTS = ("malicious", "suspicious", "undetected", "harmless", "timeout",
             "confirmed-timeout", "failure", "type-unsupported")


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def detect(header):
    if header.startswith(b"MZ") and len(header) >= 64:
        offset = int.from_bytes(header[60:64], "little")
        if 64 <= offset and header[offset:offset + 4] == b"PE\0\0":
            return "windows_pe"
    if header.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip"
    for prefix, kind in ((b"%PDF-", "pdf"), (b"\x1f\x8b", "gzip"),
                         (b"Rar!\x1a\x07", "rar"), (b"7z\xbc\xaf\x27\x1c", "7z"),
                         (b"\x7fELF", "elf")):
        if header.startswith(prefix):
            return kind
    return "desconhecido"


def fingerprint(path, limit):
    path = Path(path).expanduser()
    if path.is_symlink() or not path.is_file():
        raise ValueError("Informe um arquivo regular; links são recusados.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as source:
        before = os.fstat(source.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
            raise ValueError("Arquivo não regular ou acima do limite de 512 MiB.")
        total, digest, header = 0, hashlib.sha256(), b""
        while block := source.read(min(CHUNK, limit - total + 1)):
            if total == 0:
                header = block
            total += len(block)
            if total > limit:
                raise ValueError("Arquivo acima do limite de 512 MiB.")
            digest.update(block)
        after = os.fstat(source.fileno())
        if total != before.st_size or (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError("O arquivo mudou durante a leitura; tente novamente com uma cópia estável.")
    return digest.hexdigest(), total, detect(header), path.suffix.lstrip(".").lower()


def lookup_virustotal(sha, key, opener=None):
    if not DIGEST.fullmatch(sha):
        raise ValueError("SHA-256 inválido.")
    info = {"fonte": "VirusTotal", "consultado_em_utc": None}
    if not key or not re.fullmatch(r"[A-Za-z0-9_-]{1,256}", key):
        return {**info, "estado": "indisponivel", "motivo": "chave_ausente" if not key else "chave_invalida"}
    info["consultado_em_utc"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    req = request.Request(VT + sha, headers={"x-apikey": key, "Accept": "application/json"}, method="GET")
    if opener is None:
        opener = request.build_opener(request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(req, timeout=10) as stream:
            raw = stream.read(RESPONSE_LIMIT + 1)
        if len(raw) > RESPONSE_LIMIT:
            raise ValueError("Resposta excede limite.")
        data = json.loads(raw)["data"]
        attrs = data["attributes"]
        if data["id"] != sha or attrs.get("sha256", sha) != sha:
            raise ValueError("Resposta não corresponde ao hash solicitado.")
        counts = attrs["last_analysis_stats"]
        if not isinstance(counts, dict):
            raise ValueError("Contagens inválidas.")
        safe_counts = {k: counts[k] for k in VT_COUNTS
                       if k in counts and type(counts[k]) is int and 0 <= counts[k] <= 10000}
        if not safe_counts:
            raise ValueError("Relatório sem contagens reconhecidas.")
        timestamp = attrs.get("last_analysis_date")
        analysis_time = (datetime.fromtimestamp(timestamp, timezone.utc).isoformat()
                         if type(timestamp) is int and 0 <= timestamp <= 253402300799 else None)
        return {**info, "estado": "registro_encontrado", "analise_em_utc": analysis_time, "contagens": safe_counts}
    except error.HTTPError as exc:
        exc.close()
        if exc.code == 404:
            return {**info, "estado": "sem_registro"}
        return {**info, "estado": "indisponivel", "motivo": f"http_{exc.code}"}
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
        return {**info, "estado": "indisponivel", "motivo": "falha_ou_resposta_invalida"}


def inspect_download(path, expected=None, reference=None, consult=False, limit=LIMIT):
    if expected is not None:
        expected = expected.strip().lower()
        if not DIGEST.fullmatch(expected):
            raise ValueError("Informe um SHA-256 esperado com 64 caracteres hexadecimais.")
    if reference and not expected:
        raise ValueError("Uma referência de origem exige --sha256-esperado.")
    if reference and (len(reference) > 500 or not reference.isprintable()):
        raise ValueError("Referência inválida: use até 500 caracteres imprimíveis.")
    sha, size, kind, suffix = fingerprint(path, limit)
    comparison = "sem_referencia" if expected is None else "corresponde" if sha == expected else "diverge"
    differs = None if kind == "desconhecido" or not suffix else suffix not in EXTENSIONS[kind]
    reputation = (lookup_virustotal(sha, os.environ.get("VIRUSTOTAL_API_KEY", "")) if consult
                  else {"fonte": "VirusTotal", "estado": "nao_consultado", "consultado_em_utc": None})
    return {"versao_relatorio": 1, "sha256": sha, "bytes": size,
            "formato": {"detectado": kind, "extensao": suffix if suffix.isprintable() else "",
                        "extensao_diverge": differs},
            "referencia": {"estado": comparison, "sha256_esperado": expected, "origem_informada": reference},
            "assinatura": {"estado": "nao_verificada"},
            "reputacao": reputation,
            "limitacoes": ["Formato inferido por cabeçalho; conteúdo interno não inspecionado.",
                           "Não executa nem extrai o arquivo; não é um veredito de segurança.",
                           "A origem informada e a assinatura não são validadas neste modo.",
                           "Ausência de registro ou de detecções não comprova segurança."]}


def model_summary(report):
    safe = {"formato": report["formato"]["detectado"],
            "extensao_diverge": report["formato"]["extensao_diverge"],
            "referencia": report["referencia"]["estado"], "assinatura": report["assinatura"]["estado"],
            "reputacao": report["reputacao"]["estado"],
            "contagens": report["reputacao"].get("contagens", {})}
    return ("Explique estes estados em português, separando fatos e lacunas. "
            "Não atribua família de malware nem declare segurança; sem registro não significa seguro. "
            "Não instrua executar o arquivo. Dados: " + json.dumps(safe, ensure_ascii=False))
