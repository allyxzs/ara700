<div align="center">
  <img src="assets/logo.png" alt="ARA 700" width="720" />
  <h1>Publicação segura de projetos no GitHub</h1>
  <p>Validação local, inspeção de segredos e publicação auditável com credenciais temporárias.</p>
  <p><strong>Python 3.10+</strong> · <strong>Commit inicial verificado</strong> · <strong>Push confirmado</strong></p>
</div>

---

## Visão geral

ARA 700 é uma ferramenta de linha de comando e um módulo Python que prepara um projeto para publicação no GitHub. Ela valida a proteção de arquivos de credenciais, procura padrões de segredos, verifica se o destino está vazio e registra as etapas em JSON sem imprimir valores sensíveis.

> A ferramenta não gera código-fonte por conta própria. Ela recebe uma pasta de projeto já preparada, executa os controles de segurança e, quando autorizada, cria o repositório remoto e publica o commit inicial.

## Fluxo

```mermaid
flowchart LR
    A[Projeto local] --> B[Preflight de segurança]
    B --> C{Dry-run?}
    C -- Sim --> D[Relatório local]
    C -- Não --> E[GitHub REST API]
    E --> F[Repositório novo]
    F --> G[Git init e commit]
    G --> H[Push com autorização efêmera]
```

O fluxo interrompe antes do staging quando encontra um segredo, arquivo `.env`, `.gitignore` inadequado ou diretório que já seja um repositório Git. Um destino remoto que já existe nunca é alterado nesta versão.

## Captura de tela

![ARA 700 executando validação e dry-run](assets/terminal-preview.svg)

### Demonstração

![Demonstração animada do fluxo de validação](assets/demo.gif)

## Instalação local

Requer Python 3.10+ e Git. A instalação usa apenas a biblioteca padrão do Python para a ferramenta.

```bash
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e .
```

## Uso

Execute primeiro o modo de simulação. Ele faz a validação local, não consulta nem modifica o GitHub e não altera o estado do Git:

```bash
ara700 --source ./meu-projeto --repo meu-novo-repo --dry-run
```

Para publicar de verdade, defina as variáveis no ambiente e execute sem `--dry-run`:

```bash
export GITHUB_USERNAME="allyxzs"
export GITHUB_TOKEN="<seu-token>"
ara700 --source ./meu-projeto --repo meu-novo-repo --description "Meu projeto" --private --publish
```

O modo de execução deve ser declarado explicitamente: `--dry-run` só valida; `--publish` cria o repositório, executa `git init`, prepara os arquivos, cria o commit inicial, envia a branch `main` e confere se o remoto anuncia o mesmo SHA do commit local. O comando só informa sucesso depois dessa verificação.

No PowerShell, use `$env:GITHUB_USERNAME = "allyxzs"` e `$env:GITHUB_TOKEN = "<seu-token>"`. Não salve o token no `.env`, no código, no README ou em argumentos de linha de comando. O arquivo `.env.example` contém somente nomes de variáveis e valores fictícios/vazios.

### Criar um Fine-grained PAT

No GitHub, abra **Settings → Developer settings → Personal access tokens → Fine-grained tokens → Generate new token**. Escolha `allyxzs` como proprietário do recurso, defina uma expiração curta compatível com o trabalho e conceda somente as permissões necessárias: **Administration: write** para criar o repositório via API e **Contents: write** para enviar o commit. Restrinja o acesso aos repositórios quando isso for compatível com a criação do destino. Revogue o token ao terminar.

## Arquitetura

| Módulo | Responsabilidade |
|---|---|
| `ara700.cli` | Orquestra CLI e disponibiliza `run(args)` para integração com agentes. |
| `ara700.security` | Confere `.gitignore`, bloqueia arquivos de credenciais e varre padrões conhecidos antes do staging. |
| `ara700.github` | Consulta/cria repositórios pela API, cria o commit inicial, envia `main` e confere o SHA remoto sem gravar o token no remote ou no `.git/config`. |
| `ara700.logging` | Emite eventos JSON e remove tokens e campos de credenciais das mensagens. |

## Controles de segurança

- PAT lido somente de `GITHUB_TOKEN`; usuário de `GITHUB_USERNAME`.
- Segredo do Git enviado ao processo Git por configuração de ambiente de curta duração; não aparece na URL do remote, no histórico de shell ou na linha de comando.
- Nova varredura imediatamente antes de `git add`.
- `.env`, `.env.*`, chaves privadas, tokens GitHub, chaves AWS, URLs com credenciais e strings de conexão bloqueados.
- Repositório existente, diretório `.git` preexistente e falhas de validação abortam o fluxo.
- Eventos separados indicam início/conclusão do commit e do push; o SHA remoto é conferido antes do sucesso.
- Não há suporte a `push --force`, exclusão de repositório ou sobrescrita.
- `--dry-run` permanece inteiramente local.
- Logs estruturados não incluem resposta bruta da API, stderr do Git, conteúdo de arquivos ou tokens.

## Testes

```bash
python -m unittest discover -s tests -v
```

## Limitações conhecidas

A varredura usa padrões heurísticos e não substitui um scanner dedicado como gitleaks. Arquivos acima de 2 MB e arquivos binários são ignorados. A ferramenta recusa destinos existentes em vez de oferecer uma rotina de confirmação, reduzindo o risco de sobrescrita acidental.

## Licença

MIT — consulte [`LICENSE`](LICENSE).
