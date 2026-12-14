# Download triage / Triagem de downloads

[English](#english) · [Português](#português)

## English

This mode checks a file before execution. It hashes the file locally in chunks
(up to 512 MiB), estimates format from a bounded header, and compares the digest
with a user-provided reference. It does not execute or extract files, monitor
downloads, validate Authenticode, or claim a file is safe.

    python3 agente.py --download artifact.zip
    python3 agente.py --download artifact.zip --sha256-esperado "$EXPECTED_SHA256" --referencia "publisher manifest" --json

Use an independently trusted publisher manifest, not a checksum from the same
untrusted download page. A match shows consistency with the supplied reference,
not that the file is safe; a mismatch warrants verifying the source. ZIP-based
formats are not distinguished by inspecting their contents.

Optional reputation: configure `VIRUSTOTAL_API_KEY` outside the command line and
add `--consultar-virustotal`. The read-only [file report endpoint](https://docs.virustotal.com/reference/file-info)
receives the SHA-256, not the file, path, filename, or claimed origin. Sharing a
hash still discloses an identifier to a third party. The tool distinguishes a
found report, no record, an unavailable service and no lookup. No record and
zero detections are not evidence that the file is safe.

Add `--modelo MODEL` to ask a local Ollama model for a non-authoritative explanation.
The model receives categorical states and counts only, not the file or hash. It
cannot change the deterministic report. The default mode makes no network calls.

## Português

Este modo revisa o arquivo antes de executá-lo. Calcula SHA-256 localmente em
blocos (até 512 MiB), identifica o formato provável pelo cabeçalho e compara o
hash com uma referência fornecida. Não executa ou extrai arquivos, não monitora
downloads, não valida Authenticode e não declara o arquivo seguro.

    python3 agente.py --download arquivo.zip
    python3 agente.py --download arquivo.zip --sha256-esperado "$SHA256_ESPERADO" --referencia "manifesto do fornecedor" --json

Use um manifesto confiável do fornecedor, obtido por uma fonte independente da
página suspeita. Um hash igual confirma correspondência com a referência
fornecida, não segurança; se divergir, verifique a origem. A identificação do
contêiner ZIP não examina os componentes internos.

Para consultar reputação, configure `VIRUSTOTAL_API_KEY` fora da linha de comando
e adicione `--consultar-virustotal`. A consulta de leitura envia somente o SHA-256,
sem arquivo, caminho, nome ou origem indicada. O hash ainda é um identificador
compartilhado com um terceiro. O relatório separa registro encontrado, sem
registro, consulta indisponível e consulta não feita. Zero detecções ou ausência
de registro não tornam o download seguro.

Use `--modelo MODELO` para pedir uma explicação informativa ao Ollama em loopback.
São enviados apenas estados e contagens, sem arquivo ou hash; a IA não altera as
verificações. Sem as opções explícitas, o modo funciona offline.

**Demonstração / Demo:** `python3 -m unittest -v test_downloads` gera arquivos
inofensivos temporários, compara nomes iguais com hashes diferentes e simula
a consulta externa. Nenhuma amostra real, chave ou API externa é usada nos testes.
