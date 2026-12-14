"""Assistente local de revisão de código Python."""
import argparse
import ast
import json
import os
from pathlib import Path
import sys
import tokenize
from urllib import error, request

from amostras import inspect_sample
from downloads import inspect_download, model_summary
from inventario import read_inventory, run_exercise
from code_review import review_tree
from relatorios import compare, read_baseline, sarif

IGNORE = {".git", ".venv", "venv", "__pycache__", "node_modules"}
GUIDE = {
    "dynamic_code_or_deserialization": "Confira a origem dos dados. Prefira formatos como JSON para dados externos.",
    "shell_execution_review": "Confira a origem dos argumentos e prefira uma lista de argumentos com shell=False.",
    "unsafe_yaml_loader_review": "Verifique o Loader utilizado e considere yaml.safe_load para dados externos.",
}


def inspect_project(path):
    root = Path(path).expanduser()
    if root.is_symlink() or not (root.is_dir() or (root.is_file() and root.suffix == ".py")):
        raise ValueError("Informe uma pasta ou um arquivo .py regular.")
    findings, skipped = [], []
    covered = []

    def walk_error(exc):
        skipped.append({"arquivo": exc.filename, "motivo": str(exc)})

    def sources():
        if root.is_file():
            yield root
            return
        for folder, dirs, files in os.walk(root, onerror=walk_error):
            dirs[:] = sorted(d for d in dirs if d not in IGNORE and not (Path(folder) / d).is_symlink())
            for name in sorted(files):
                if name.endswith(".py"):
                    yield Path(folder) / name

    for file in sources():
        name = str(file.relative_to(root)) if root.is_dir() else file.name
        try:
            if file.is_symlink() or not file.is_file() or file.stat().st_size > 300_000:
                skipped.append({"arquivo": name, "motivo": "link, tipo especial ou acima de 300 KB"})
                continue
            with tokenize.open(file) as stream:
                tree = ast.parse(stream.read(), filename=name)
            for item in review_tree(tree, name):
                item["remediation"] = GUIDE[item["rule"]]
                findings.append(item)
            covered.append(name)
        except (SyntaxError, UnicodeError, OSError, ValueError, RecursionError) as exc:
            skipped.append({"arquivo": name, "motivo": str(exc)})
    return {"arquivos_analisados": covered, "analisados": len(covered), "achados": findings, "ignorados": skipped}


class NoRedirect(request.HTTPRedirectHandler):
    """Keep optional model requests on the configured loopback endpoint."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def local_model_opener():
    return request.build_opener(request.ProxyHandler({}), NoRedirect())


def explain(report, model):
    totals = {}
    for item in report["achados"]:
        rule = item["rule"]
        totals[rule] = totals.get(rule, 0) + 1
    prompt = ("Explique em português como um mantenedor pode revisar estas categorias "
              "de alerta estático. Diferencie suspeitas de fatos. Contagens por regra: "
              + json.dumps(totals))
    return generate_local(prompt, model)


def generate_local(prompt, model):
    payload = json.dumps({"model": model, "prompt": prompt, "stream": False}).encode()
    req = request.Request("http://127.0.0.1:11434/api/generate", data=payload,
                          headers={"Content-Type": "application/json"})
    with local_model_opener().open(req, timeout=120) as result:
        data = result.read(1_000_001)
        if len(data) > 1_000_000:
            raise ValueError("Resposta do modelo excede 1 MB.")
        response = json.loads(data)["response"]
        if not isinstance(response, str):
            raise ValueError("Resposta do modelo inválida.")
        return response


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("caminho", nargs="?", help="Arquivo ou pasta de código Python")
    modes.add_argument("--download", metavar="ARQUIVO", help="Triagem de download sem execução ou extração")
    modes.add_argument("--amostra", metavar="ARQUIVO", help="Triagem estática de uma amostra Python")
    modes.add_argument("--nmap-xml", metavar="ARQUIVO", help="Interpretar inventário XML existente")
    modes.add_argument("--exercicio-http", action="store_true", help="Executar exercício HTTP em loopback")
    formats = parser.add_mutually_exclusive_group()
    formats.add_argument("--sarif", action="store_true", help="Exportar SARIF 2.1.0")
    parser.add_argument("--base", help="Comparar com uma revisão JSON anterior")
    formats.add_argument("--json", action="store_true", help="Produzir relatório JSON")
    parser.add_argument("--modelo", help="Pedir explicação ao modelo já instalado no Ollama local")
    parser.add_argument("--sha256-esperado", help="Hash de referência informado pelo usuário")
    parser.add_argument("--referencia", help="Rótulo local da origem do hash esperado")
    parser.add_argument("--consultar-virustotal", action="store_true",
                        help="Envia apenas o SHA-256 ao VirusTotal; requer VIRUSTOTAL_API_KEY")
    args = parser.parse_args()
    if args.download is not None:
        if args.sarif or args.base:
            parser.error("--download não aceita --sarif nem --base.")
        try:
            report = inspect_download(args.download, args.sha256_esperado, args.referencia,
                                      args.consultar_virustotal)
        except (ValueError, OSError) as exc:
            parser.error(str(exc))
        if args.modelo:
            try:
                report["explicacao_informativa"] = generate_local(model_summary(report), args.modelo)
            except (OSError, ValueError, TypeError, KeyError, RecursionError):
                print("Ollama indisponível. As verificações foram preservadas.", file=sys.stderr)
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print(f"SHA-256: {report['sha256']}")
            print(f"Tamanho: {report['bytes']} bytes | formato: {report['formato']['detectado']}")
            if report["formato"]["extensao_diverge"]:
                print("A extensão diverge do formato detectado.")
            print(f"Referência: {report['referencia']['estado']} | assinatura: {report['assinatura']['estado']}")
            print(f"VirusTotal: {report['reputacao']['estado']}")
            if "contagens" in report["reputacao"]:
                print("Contagens: " + json.dumps(report["reputacao"]["contagens"]))
            if report["reputacao"]["consultado_em_utc"]:
                print(f"Consulta (UTC): {report['reputacao']['consultado_em_utc']}")
            for note in report["limitacoes"]:
                print(f"Limite: {note}")
            if "explicacao_informativa" in report:
                explanation = report['explicacao_informativa']
                printable = ''.join(c for c in explanation if c in "\n\t" or c.isprintable())
                print("Explicação do modelo (não é evidência): " + printable)
        return 0
    if args.sha256_esperado is not None or args.referencia is not None or args.consultar_virustotal:
        parser.error("As opções de download exigem --download.")
    if args.amostra or args.nmap_xml or args.exercicio_http:
        if args.sarif or args.modelo or args.base:
            parser.error("Neste modo, use --json para exportar o resultado.")
        try:
            if args.amostra:
                report = inspect_sample(args.amostra)
                if not args.json:
                    print(f"SHA-256: {report['sha256']}")
                    print(f"Estado: {report['estado']}. Indicadores: {len(report['indicadores'])}")
                    if "motivo" in report:
                        print(report["motivo"])
                    for item in report["indicadores"]:
                        print(f"Linha {item['linha']}  {item['categoria']}  {item['chamada']}")
            elif args.nmap_xml:
                report = read_inventory(args.nmap_xml)
                if not args.json:
                    print(f"{report['hosts']} host(s), {len(report['portas'])} porta(s) explícita(s).")
                    for row in report["portas"]:
                        host = ", ".join(row["enderecos"]) or f"Host {row['host']}"
                        print(f"{host}  {row['porta']}/{row['protocolo']}  {row['estado']}  "
                              f"{row['servico']}  {row['prioridade']}  {row['orientacao']}")
                    for note in report["avisos"]:
                        print(f"Aviso: {note}")
                    print(f"SHA-256: {report['sha256']}")
            else:
                report = run_exercise()
                if not args.json:
                    for phase in ("antes", "depois"):
                        print(f"{phase}: HTTP {report[phase]['http']}, nosniff={report[phase]['nosniff']}")
                    print("Aprovado" if report["aprovado"] else "Falhou")
            if args.json:
                print(json.dumps(report, ensure_ascii=False, indent=2))
            if report.get("estado") == "inconclusivo":
                return 2
            return 1 if report.get("aprovado") is False else 0
        except (ValueError, OSError) as exc:
            parser.error(str(exc))
    if args.caminho is None:
        parser.error("Informe um caminho, --download, --amostra, --nmap-xml ou --exercicio-http.")
    if args.sarif and (args.base or args.modelo):
        parser.error("--sarif exporta somente a revisão atual. Use --json para comparação ou IA.")
    try:
        report = inspect_project(args.caminho)
        if args.base:
            report["comparacao"] = compare(read_baseline(args.base), report)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    if args.modelo:
        try:
            report["explicacao"] = explain(report, args.modelo)
        except (OSError, error.URLError, ValueError, KeyError) as exc:
            print(f"Ollama indisponível ({exc}). A revisão estática foi preservada.", file=sys.stderr)
    if args.sarif:
        print(json.dumps(sarif(report, GUIDE), ensure_ascii=False, indent=2))
    elif args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(f"{report['analisados']} arquivo(s) analisado(s), {len(report['achados'])} alerta(s).")
        for item in report["achados"]:
            print(f"{item['file']}:{item['line']}  {item['rule']}  {item['remediation']}")
        for item in report["ignorados"]:
            print(f"Ignorado: {item['arquivo']} — {item['motivo']}")
        if args.base:
            delta = report["comparacao"]
            print(f"Comparação: {delta['persistentes']} alerta(s) persistente(s).")
            for status in ("novos", "ausentes", "sem_cobertura"):
                print(f"{status}: {len(delta[status])}")
                for item in delta[status]:
                    print(f"  {item['file']}:{item['line']}  {item['rule']}")
        if "explicacao" in report:
            print(report["explicacao"])


if __name__ == "__main__":
    sys.exit(main())
