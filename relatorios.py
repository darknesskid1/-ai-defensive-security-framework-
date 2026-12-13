"""Comparação de revisões e exportação SARIF 2.1.0."""
from collections import defaultdict, deque
import json
from pathlib import Path
from urllib.parse import quote


BASELINE_LIMIT = 8 * 1024 * 1024


def read_baseline(path):
    file = Path(path)
    if file.is_symlink() or not file.is_file():
        raise ValueError("A base precisa ser um arquivo regular.")
    with file.open("rb") as stream:
        raw = stream.read(BASELINE_LIMIT + 1)
    if len(raw) > BASELINE_LIMIT:
        raise ValueError("A base excede 8 MiB.")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("achados"), list):
        raise ValueError("A base precisa ser um relatório produzido com --json.")
    for row in data["achados"]:
        if not isinstance(row, dict) or not all(isinstance(row.get(k), str) for k in ("file", "rule")):
            raise ValueError("Achado inválido no relatório de referência.")
        if type(row.get("line")) is not int or not isinstance(row.get("fingerprint", ""), str):
            raise ValueError("Linha ou identificador inválido no relatório de referência.")
    return data


def compare(previous, current):
    pending = defaultdict(deque)
    old = previous["achados"]
    # Relatórios da primeira edição identificavam alertas apenas pela linha.
    for index, row in enumerate(old):
        key = row["file"], row["rule"], row.get("fingerprint", row["line"])
        pending[key].append(index)

    matched = set()
    new = []
    for row in current["achados"]:
        prefix = row["file"], row["rule"]
        candidates = pending[(*prefix, row["fingerprint"])] or pending[(*prefix, row["line"])]
        if candidates:
            matched.add(candidates.popleft())
        else:
            new.append(row)

    cleared, unknown = [], []
    covered = set(current["arquivos_analisados"])
    for index, row in enumerate(old):
        if index not in matched:
            (cleared if row["file"] in covered else unknown).append(row)
    return {"novos": new, "persistentes": len(matched), "ausentes": cleared, "sem_cobertura": unknown}


def sarif(report, guide):
    results = []
    for row in report["achados"]:
        location = {"artifactLocation": {"uri": quote(row["file"], safe="/")},
                    "region": {"startLine": row["line"]}}
        results.append({"ruleId": row["rule"], "level": "warning",
                        "message": {"text": row["remediation"]},
                        "locations": [{"physicalLocation": location}]})
    rules = [{"id": key, "shortDescription": {"text": value}} for key, value in guide.items()]
    run = {"tool": {"driver": {"name": "Kali AI Security Framework Agent", "rules": rules}},
           "results": results, "properties": {"analisados": report["analisados"],
                                               "ignorados": report["ignorados"]}}
    return {"version": "2.1.0", "runs": [run]}
