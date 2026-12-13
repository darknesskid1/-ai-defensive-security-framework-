"""Triagem de chamadas explícitas em texto Python, sem carregar a amostra."""
import ast
import hashlib
from pathlib import Path

CATEGORIES = {
    "processo": ("os.system", "os.popen", "subprocess.run", "subprocess.Popen",
                 "subprocess.call", "subprocess.check_output", "subprocess.check_call"),
    "rede": ("socket.create_connection", "urllib.request.urlopen", "requests.get",
             "requests.post", "requests.request"),
    "arquivo": ("os.remove", "os.unlink", "os.replace", "shutil.rmtree"),
    "execucao_dinamica": ("exec", "eval", "pickle.load", "pickle.loads"),
}
RULES = {name: category for category, names in CATEGORIES.items() for name in names}
LIMIT = 300_000


def dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        return ".".join([node.id, *reversed(parts)])
    return ""


def inspect_sample(path):
    file = Path(path)
    if file.is_symlink() or not file.is_file():
        raise ValueError("Informe um arquivo regular.")
    with file.open("rb") as stream:
        data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("A amostra excede 300 KB.")
    report = {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data),
              "estado": "analisado", "indicadores": []}
    try:
        tree = ast.parse(data)
    except (SyntaxError, ValueError, UnicodeError, RecursionError) as exc:
        report.update(estado="inconclusivo", motivo=type(exc).__name__)
        return report
    # Only unconditional top-level imports are used for name normalization.
    aliases = {}
    for statement in tree.body:
        if isinstance(statement, ast.Import):
            for item in statement.names:
                if item.asname:
                    aliases[item.asname] = item.name
        elif isinstance(statement, ast.ImportFrom) and statement.module and not statement.level:
            for item in statement.names:
                aliases[item.asname or item.name] = statement.module + "." + item.name
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            head, sep, rest = dotted(node.func).partition(".")
            name = aliases.get(head, head) + sep + rest
            if name in RULES:
                report["indicadores"].append({"linha": node.lineno, "categoria": RULES[name],
                                              "chamada": name})
    report["indicadores"].sort(key=lambda row: row["linha"])
    return report
