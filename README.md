# AI Defensive Security Framework — Community Edition

**Local-first, auditable security review for students, developers and small teams.**

[Português (Brasil)](README.pt-BR.md) · [MIT License](LICENSE) · [Roadmap](docs/ROADMAP.md) · [Support development](https://github.com/sponsors/darknesskid1)

An independent project by Wallison Avelino. This community edition focuses on offline analysis and reproducible defensive exercises, not autonomous exploitation. It is intended for systems and files you own or are authorized to review.

## Check a download before running it

Use `python3 agente.py --download artifact.zip --json` for offline triage. See [download triage](docs/DOWNLOAD_TRIAGE.md) for reference hashes, opt-in reputation and limitations.

## What works in the current code

| Capability | Scope |
| --- | --- |
| Python source review | AST-based checks for selected unsafe calls; no execution of reviewed source |
| Baseline comparison | Tracks new, absent and uncovered findings |
| JSON / SARIF 2.1.0 | Structured review output and integration with compatible tools |
| Nmap XML review | Offline interpretation of existing authorized inventory files |
| HTTP control exercise | Local loopback-only demonstration of a response header |
| Python artifact triage | SHA-256 and selected syntactic indicators; no execution of the input |
| Optional Ollama explanations | Rule names and counts sent to a local loopback endpoint; static review remains available without AI |

## Quick start

Clone the public community repository and use the following commands. Requirements: Python 3.11+ on Linux. The static review uses the Python standard library; no paid API or model is required.

```bash
git clone https://github.com/darknesskid1/-ai-defensive-security-framework-.git
cd -- -ai-defensive-security-framework-
python3 -m unittest -v
python3 agente.py examples --json
```

Use the [reproducible demonstration](docs/DEMO.md) to try the offline workflow with synthetic data. Review the [Portuguese manual](README.pt-BR.md) for the complete command reference.

## Privacy and limitations

A finding is a review signal, not a confirmed vulnerability. The analyzer does not cover all aliases, data flow, dependencies, runtime behavior or binary formats. An empty report is not proof of security. Keep client data, real incident evidence, credentials and generated reports outside the repository. Local inference is optional; this project is not affiliated with or endorsed by any university, AI provider or sponsor.

## Sponsor independent defensive research

Your support helps fund maintenance, reproducible tests, documentation in English and Portuguese, and secure development infrastructure. Funding does not purchase access to private investigations or influence security findings.

[Become a sponsor](https://github.com/sponsors/darknesskid1) · [Funding priorities](docs/SPONSORSHIP.md) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

**Release:** [v0.1.0](https://github.com/darknesskid1/-ai-defensive-security-framework-/releases/tag/v0.1.0), the first public Community Edition release. All 23 automated tests passed on the tagged commit ([CI results](https://github.com/darknesskid1/-ai-defensive-security-framework-/actions/runs/49196380316)). This early release is not a claim of production readiness.
