# Arquitetura — Laboratório de Vulnerabilidades Web

## Visão geral

Aplicação web educacional **local e intencionalmente vulnerável** em Python (somente biblioteca padrão, `http.server`), com 4 lições guiadas que mostram a versão vulnerável e a corrigida lado a lado. Roda exclusivamente em `127.0.0.1`, com dados 100% fictícios em memória, sem banco de dados real e sem coleta de credenciais.

## Componentes implementados

Tudo em `src/main.py`, com a lógica das lições separada do servidor para ser testável sem rede:

- **Conteúdo das lições** (`LICOES`): cada lição tem id, título, resumo, explicação da falha, defesa e exemplo de código seguro. Usuários fictícios em `USUARIOS_FICTICIOS`; "sessão" fictícia da lição de IDOR = usuária 1.
- **Lógica pura das lições**: `xss_vulneravel`/`xss_corrigido` (sem escape × `html.escape`); `sqli_simulada_vulneravel`/`sqli_simulada_corrigida` (encenação sem SQL real: padrão com aspas + lógica booleana devolve todos os fictícios na vulnerável e ninguém na parametrizada); `idor_vulneravel`/`idor_corrigido` (entrega qualquer perfil × confere o dono); `CABECALHOS_SEGUROS` (CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`).
- **Páginas** (`pagina_inicial`, `pagina_licao`, `pagina_cabecalhos`, `_pagina`): HTML simples em português, sempre com o aviso "LABORATÓRIO LOCAL — nunca exponha" e o aviso ético. Entradas do visitante são escapadas ao montar formulários/código exibido; a única reflexão sem escape é a demonstração intencional da lição de XSS, dentro do laboratório local.
- **Servidor** (`Manipulador`, `criar_servidor`, `validar_host`): `ThreadingHTTPServer` com bind **somente** em `127.0.0.1` — `validar_host` recusa qualquer outro host (inclusive `0.0.0.0` e `localhost`). Rotas: `/`, `/licao/<id>`, `/cabecalhos/vulneravel`, `/cabecalhos/corrigido` e 404 com aviso. Log de acesso silenciado.
- **CLI** (`criar_parser`, `main`, `listar_licoes`): `--help` em português com avisos; `--listar-licoes` não sobe servidor; o servidor só sobe com `--servir` + confirmação `--entendi-que-e-local` (ou digitar `LOCAL` num terminal interativo); `--porta` configurável (1–65535); erros claros em português com código de saída 2.

## Testes

`tests/test_main.py` (17 testes, `unittest`): completude das 4 lições, comportamento vulnerável × corrigido de cada lógica, aviso local em todas as páginas, travas (host externo recusado, sem `--servir`/sem confirmação nada sobe, porta inválida), `--listar-licoes` e o servidor real em `127.0.0.1` com **porta efêmera**, sempre encerrado (`shutdown` + `server_close` + join da thread) — nenhum servidor fica rodando após os testes.

## Princípios

- Segurança do laboratório primeiro: loopback apenas, confirmação explícita, avisos em toda página e no terminal.
- Ensinar a **correção** junto da falha; dados fictícios; nada de instrução para atacar terceiros.
- Biblioteca padrão apenas; menor fluxo completo; exemplos reproduzíveis e testes junto do código.
- Não coletar nem enviar dados: sem logs de acesso, sem persistência, sem rede externa.
