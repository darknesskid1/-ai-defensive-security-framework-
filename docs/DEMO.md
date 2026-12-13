# Reproducible local demo / Demonstração local

Use only the synthetic examples included with this repository. No credentials, network targets or real incidents are needed.

From the repository root:

```bash
python3 -m unittest -v
python3 agente.py examples --json
python3 agente.py examples --sarif
python3 agente.py --nmap-xml examples/inventory.xml --json
python3 agente.py --exercicio-http --json
```

The source-review fixture contains an intentionally flagged call in a comment-free example function. The analyzer parses it without invoking the function. The inventory fixture uses loopback and is fabricated; no scan was performed. The final exercise uses a temporary loopback server only.

Expected: a structured source-review signal, an offline inventory report and a local HTTP header exercise. Results are not measurements of real-world vulnerability prevalence. Run tests for exact assertions and record the commit hash when reporting results.

Em português: use apenas os exemplos fictícios. Não execute os arquivos de entrada como programas. O inventário XML é sintético, não resultado de uma varredura real.
