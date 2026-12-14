# AI Defensive Security Framework · Edição comunitária

Assistente gratuito de terminal para revisar projetos Python no Kali ou em outro Linux. Usa a biblioteca padrão do Python 3.11+ e as regras de análise estática da Agent Edition v0.3 de Wallison Avelino. Licença MIT.

## Triar um download antes de executar

Use `python3 agente.py --download arquivo.zip --json` para triagem local. Veja [origem, reputação e limites](docs/DOWNLOAD_TRIAGE.md#português).

## Primeira revisão

Na pasta do repositório, execute:

```bash
python3 agente.py /caminho/do/projeto
python3 agente.py /caminho/do/projeto --json > revisao.json
```

Cada alerta identifica arquivo, linha, regra e sugestão de revisão. O analisador lê a árvore sintática sem executar o projeto. Detecta chamadas diretas de execução dinâmica, desserialização, uso de shell e carregamento de YAML. A confirmação depende da origem dos dados e do contexto. Aliases, fluxo de dados e dependências ficam fora da cobertura. A revisão ignora ambientes virtuais, links e arquivos acima de 300 KB. O relatório lista arquivos Python ilegíveis, inválidos ou pulados pelo limite.

## Explicações com IA local

Com Ollama em execução e um modelo instalado, use:

```bash
python3 agente.py /caminho/do/projeto --modelo qwen3:4b-instruct
```

O assistente envia ao Ollama em loopback somente nomes de regras e contagens. Se o modelo estiver indisponível, a análise estática continua disponível.

## Testes

```bash
python3 -m unittest -v
```

A suíte inclui o caminho normal da CLI, regras de detecção, cobertura parcial, links simbólicos e uma resposta simulada do Ollama. Nenhum download de modelo é necessário para testar.

## Acompanhar mudanças

Execute a primeira linha antes de modificar o projeto. Depois das mudanças, analise a mesma pasta novamente:

```bash
python3 agente.py /caminho/do/projeto --json > antes.json
python3 agente.py /caminho/do/projeto --base antes.json
python3 agente.py /caminho/do/projeto --base antes.json --json > depois.json
```

A comparação identifica cada chamada por arquivo, regra e estrutura sintática. Inserir comentários ou mover a chamada para outra linha do mesmo arquivo preserva a correspondência. Chamadas idênticas são contadas por ocorrência. Em relatórios antigos, a correspondência usa a linha. Use sempre a mesma raiz de análise.

**Novos** são alertas que não apareciam na base. **Ausentes** são alertas que deixaram de aparecer em arquivos lidos com sucesso. **Sem cobertura** reúne alertas anteriores cujos arquivos foram removidos, renomeados, ignorados ou ficaram ilegíveis. Uma mudança de código ou caminho pode alterar a identidade de um alerta.

## Exportar para ferramentas de revisão

```bash
python3 agente.py /caminho/do/projeto --sarif > revisao.sarif
```

A exportação SARIF 2.1.0 inclui caminhos relativos, linhas, regras e orientações. A saída JSON do assistente continua sendo o formato usado como base de comparação.

## Revisar evidências de rede

```bash
python3 agente.py --nmap-xml inventario.xml
python3 agente.py --nmap-xml inventario.xml --json > inventario-revisado.json
```

A entrada é uma coleta Nmap existente em XML UTF-8 de até 8 MiB. A revisão é offline. Mostra as portas explicitamente listadas por host, preserva estados ambíguos e identifica coletas sem confirmação de conclusão. O SHA-256 identifica o arquivo lido. Estatísticas agregadas de portas e resultados de scripts do Nmap ficam fora da análise. A prioridade vem do estado aberto e do nome de serviço informado pelo Nmap. Cabe verificar o protocolo efetivo, a necessidade do serviço e as restrições de acesso antes de concluir que há risco.

## Exercício prático de verificação HTTP

```bash
python3 agente.py --exercicio-http
```

O exercício abre um servidor temporário em loopback, faz uma requisição HEAD e registra se a resposta contém o cabeçalho X-Content-Type-Options com valor nosniff. Repete a observação em um servidor com o controle ativado e encerra ambos. O resultado aprovado exige HTTP 200 nas duas etapas, ausência do cabeçalho na primeira e presença na segunda. A opção --json produz evidência estruturada. O exercício verifica o cabeçalho na resposta HTTP; comportamento de navegadores fica fora da cobertura.

## Triagem estática de amostras Python

Mantenha a amostra fora da pasta de instalação do agente. A partir da pasta do projeto, indique o arquivo como dado de entrada:

```bash
python3 agente.py --amostra /caminho/da/amostra.txt --json
```

O agente calcula o SHA-256 dos bytes originais e analisa a sintaxe Python de arquivos de até 300 KB, inclusive com extensão .txt. O relatório identifica linha, categoria e chamada de APIs selecionadas de rede, criação de processos, remoção de arquivos e execução dinâmica. Argumentos e conteúdo do arquivo ficam fora do relatório. Nenhuma chamada da amostra é executada. Falhas de interpretação produzem estado inconclusivo e código de saída 2.

Os indicadores são referências sintáticas. A cobertura inclui aliases de importações simples no nível superior. Chamadas indiretas, redefinições de nomes, comportamento em tempo de execução e outros formatos exigem revisão separada. Uma lista vazia de indicadores não atesta segurança.


[English README](README.md) · [Roteiro](docs/ROADMAP.md) · [Apoie o projeto](https://github.com/sponsors/darknesskid1)
