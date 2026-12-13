"""Regras de triagem derivadas da Agent Edition v0.3 de Wallison Avelino."""
import ast
import hashlib


def review_tree(tree, file):
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        call = node.func
        name = (call.id if isinstance(call, ast.Name) else
                ((call.value.id + "." + call.attr) if isinstance(call, ast.Attribute)
                 and isinstance(call.value, ast.Name) else ""))
        rule = None
        if name in {"eval", "exec", "pickle.loads", "pickle.load"}:
            rule = "dynamic_code_or_deserialization"
        elif name in {"os.system", "subprocess.run", "subprocess.Popen", "subprocess.call"}:
            if name == "os.system" or any(k.arg == "shell" and
                  isinstance(k.value, ast.Constant) and k.value.value is True
                  for k in node.keywords):
                rule = "shell_execution_review"
        elif name == "yaml.load":
            rule = "unsafe_yaml_loader_review"
        if rule:
            fingerprint = hashlib.sha256(ast.dump(node).encode()).hexdigest()
            findings.append({"file": str(file), "line": node.lineno, "rule": rule,
                             "fingerprint": fingerprint, "state": "suspeito", "remediation": "Revisar o contexto manualmente"})
    return findings
