# Laboratório de Vulnerabilidades Web

![Laboratório de Vulnerabilidades Web](assets/banner.svg)

<p align="center"><img src="assets/logo.svg" alt="Logotipo Laboratório de Vulnerabilidades Web" width="120"></p>

Aplicação local e intencionalmente vulnerável para estudar falhas web com segurança, sem expor nada na internet — cada lição mostra a versão vulnerável e a corrigida lado a lado.

> **Status:** MVP funcional testado em 2026-12-17 — CLI em Python (só biblioteca padrão), 17 testes automatizados passando, 4 lições guiadas e servidor restrito a 127.0.0.1 com confirmação de entendimento local.

## ⚠️ Uso ético e autorizado (leia antes)

Esta é uma ferramenta **educacional e defensiva** de cibersegurança, feita para você entender como falhas web clássicas funcionam **e como corrigi-las**, num laboratório que roda só no seu computador. Use o que aprender para defender sistemas seus ou com **autorização expressa e documentada**. **Nunca teste vulnerabilidades em sites ou sistemas de terceiros sem permissão** — isso pode ser crime e não é o objetivo deste projeto.

Travas do próprio laboratório, reforçadas no código:

- O servidor escuta **exclusivamente em 127.0.0.1** (este computador). Qualquer outro host — incluindo `0.0.0.0` — é **recusado** com mensagem clara. Nunca exponha este laboratório na rede local nem na internet.
- Ele só sobe com o comando explícito `--servir` **e** a confirmação `--entendi-que-e-local` (ou digitando `LOCAL` no terminal). Sem isso, nada é iniciado.
- Toda página e o terminal exibem o aviso de laboratório local.
- Dados **100% fictícios**: não há banco de dados real, senhas reais nem coleta de credenciais. A lição de SQL injection é **simulada** por lógica fictícia (sem SQL de verdade).

## O que ela faz

Quatro lições guiadas, cada uma com demonstração, explicação da falha, como se defender e exemplo de código seguro:

1. **XSS refletido** — texto do visitante devolvido sem escape versus com `html.escape`.
2. **SQL injection (simulada)** — busca "montada colando texto" versus busca parametrizada, encenadas sobre usuários fictícios, sem banco real.
3. **IDOR simulado** — trocar o `id` na URL mostra o dado de outra pessoa fictícia quando o servidor não confere o dono, versus a versão que confere a "sessão".
4. **Cabeçalhos de segurança HTTP** — resposta sem proteção versus com CSP, `X-Content-Type-Options`, `X-Frame-Options` e `Referrer-Policy` (compare na aba Rede do navegador).

Além disso: `--listar-licoes` mostra as lições sem subir servidor nenhum, e a porta local é configurável (`--porta`).

## Instalação

Requer apenas **Python 3.10+** — nenhuma dependência externa, nada para instalar com pip.

```bash
git clone https://github.com/AllisonGrativol/laboratorio-de-vulnerabilidades-web.git
cd laboratorio-de-vulnerabilidades-web
python3 src/main.py --help
```

## Uso

### 1. Listar as lições (sem subir servidor)

```bash
python3 src/main.py --listar-licoes
```

Saída real:

```text
Lições do Laboratório de Vulnerabilidades Web (local, dados fictícios):
  1. [xss-refletido] XSS refletido (Cross-Site Scripting)
     Texto digitado pelo visitante é devolvido na página sem escape, e o navegador o interpreta como HTML.
  2. [sql-injection-simulada] SQL injection (simulada, sem banco real)
     Consulta montada colando texto do usuário na frase SQL versus consulta parametrizada. Aqui é só uma simulação com lógica fictícia — não há SQL nem banco de dados.
  3. [idor-simulado] IDOR simulado (acesso direto a objeto)
     Trocar o id na URL mostra o dado de outra pessoa quando o servidor não confere se aquele objeto é seu.
  4. [cabecalhos-seguranca] Cabeçalhos de segurança HTTP
     Resposta sem cabeçalhos de proteção versus resposta com CSP, X-Content-Type-Options, proteção contra iframe e Referrer-Policy.

Para subir o laboratório neste computador:
  python3 src/main.py --servir --entendi-que-e-local
LABORATÓRIO LOCAL — aplicação intencionalmente vulnerável para estudo neste computador. Nunca exponha na rede nem na internet.
```

### 2. Subir o laboratório (só neste computador)

```bash
python3 src/main.py --servir --entendi-que-e-local
# Laboratório no ar em http://127.0.0.1:8000/ (somente neste computador). Ctrl+C para encerrar.
```

Abra `http://127.0.0.1:8000/` no navegador e siga as lições. Para outra porta: `--porta 8001`. Sem `--entendi-que-e-local`, ele pede para digitar `LOCAL` no terminal; fora de um terminal, recusa. Tentar `--host 0.0.0.0` é recusado sempre — de propósito.

## Testes

17 testes com `unittest` (biblioteca padrão) — lógica das lições, travas de segurança (host externo recusado, sem confirmação não sobe) e o servidor de verdade em **127.0.0.1 numa porta efêmera**, sempre encerrado ao fim de cada teste:

```bash
python3 -m unittest discover -s tests -v
# Ran 17 tests ... OK
```

## Limites honestos

- É um laboratório **didático e pequeno**: 4 lições clássicas, sem login real, sem banco de dados e sem persistência. Não substitui estudar cada tema a fundo nem um ambiente de treino completo.
- A SQL injection é **encenada** (lógica fictícia imita o efeito): você aprende o conceito e a correção (consultas parametrizadas), mas não pratica SQL de verdade aqui.
- As versões "vulneráveis" são vulneráveis de propósito **dentro do laboratório**; a trava de 127.0.0.1 e a confirmação reduzem o risco, mas a responsabilidade de nunca expor o servidor é de quem roda.
- O servidor é o `http.server` da biblioteca padrão: ótimo para estudo local, **não** é um servidor de produção.

## Estrutura

```text
.
├── assets/banner.svg
├── docs/architecture.md
├── src/main.py          # CLI + servidor local 127.0.0.1 (biblioteca padrão)
├── tests/test_main.py   # 17 testes, servidor em porta efêmera e encerrado
├── PROMPT-MUSE.md
├── .gitignore
├── LICENSE
└── README.md
```

## Roadmap

- [x] Definir o menor caso de uso funcional (lições locais guiadas)
- [x] Implementar o núcleo com testes (4 lições, vulnerável × corrigido)
- [x] Adicionar exemplo reproduzível de uso (`--listar-licoes`)
- [x] Revisar segurança, privacidade e limites (só 127.0.0.1, confirmação LOCAL, dados fictícios)
- [ ] Novas lições defensivas (ex.: CSRF e cookies seguros, também simuladas)
- [ ] Página de revisão rápida ("checklist de defesa") resumindo as correções

## PROMPT PARA COLOCAR NO MUSE

Copie o texto abaixo e cole no Muse para ele instalar, implementar, testar e deixar esta ferramenta funcionando no seu computador:

```text
Muse, instale e deixe funcionando neste computador a ferramenta Laboratório de Vulnerabilidades Web.

Repositório: https://github.com/AllisonGrativol/laboratorio-de-vulnerabilidades-web
O que ela é: Aplicação local e intencionalmente vulnerável para estudar falhas web com segurança, sem expor nada na internet.
Topics do projeto: python, cybersecurity, web-security, lab, educacao

Faça tudo, nesta ordem, sem pular etapa:

1. ANALISE O REPOSITÓRIO INTEIRO antes de programar: README.md, docs/architecture.md, descrição, topics e estrutura de pastas. Entenda qual é a ferramenta, para quem ela serve e qual é o menor funcionamento real e útil dela. Se algo estiver ambíguo, escolha a opção mais simples e segura e me diga o que escolheu.

2. IMPLEMENTE O CÓDIGO COMPLETO E FUNCIONAL dentro de src/, certinho e organizado: ponto de entrada claro (ex.: src/main.py ou CLI equivalente), código limpo e comentado em português onde ajudar, mensagens de erro claras, sem senha/token/dado pessoal no código, e requirements.txt ou pyproject.toml quando houver dependências (prefira biblioteca padrão e ferramentas gratuitas). Nada de código de mentira, função vazia ou "TODO" no caminho principal.

3. CRIE TESTES em tests/ cobrindo o caminho principal e os erros mais comuns, e RODE os testes até todos passarem. Se um teste falhar, corrija o código, não o teste só para passar.

4. INSTALE A FERRAMENTA NESTE COMPUTADOR: baixe/clone o repositório, instale as dependências, configure o que for preciso e deixe um comando ou atalho pronto para eu usar. Peça minha confirmação antes de instalar algo fora da pasta do projeto ou que peça permissão de administrador, e não apague meus arquivos.

5. DOCUMENTE INSTALAÇÃO E USO passo a passo no README, em português brasileiro simples, com exemplos reais de comando (entrada e saída esperada), para qualquer pessoa saber utilizar a ferramenta certinho sem precisar adivinhar nada. Atualize o README somente com o que foi realmente implementado e testado — nunca apresente como pronto algo que não funciona.

6. ORGANIZE AS IMAGENS: mantenha o banner em assets/banner.svg referenciado no topo do README e, quando fizer sentido, adicione diagrama ou imagem de exemplo em assets/ explicando o fluxo da ferramenta. Deixe a estrutura profissional: README, PROMPT-MUSE.md, docs/architecture.md, LICENSE, .gitignore, src/, tests/ e assets/.

SEGURANÇA E ÉTICA: esta é uma ferramenta educacional/defensiva. Ela só pode ser usada em sistemas próprios, laboratório local ou alvos com autorização expressa e escopo documentado. Não implemente função para invadir, danificar, roubar dados ou burlar proteção de terceiros; inclua esse aviso no README e, quando fizer sentido, uma confirmação de autorização antes de executar.

7. VERIFIQUE EXECUTANDO DE VERDADE: rode a ferramenta com um exemplo real, mostre a saída, rode os testes de novo e só considere pronto quando funcionar. No final, me entregue um resumo curto: o que a ferramenta faz, onde ficou instalada, o comando para usar, o que foi testado e passou, e como desinstalar se eu quiser.

Meta: sair de repositório só organizado para ferramenta nota 10 — funcionando, testada, documentada e bonita.

AUTONOMIA TOTAL (prompt único): este é um super prompt de ponta a ponta — eu mando uma vez só e você faz tudo lá dentro, sem eu precisar mandar vários comandos depois. Não pare no meio, não faça perguntas desnecessárias e decida sozinho todos os detalhes razoáveis (estrutura, nomes de arquivos, biblioteca gratuita, formato de saída). Só pare e me pergunte se houver bloqueio real de permissão/segurança ou uma decisão que só eu posso tomar. Se uma etapa falhar, tente outra forma segura antes de desistir, e continue até a ferramenta estar funcionando e testada.
```

## Licença

MIT. Consulte `LICENSE`.
