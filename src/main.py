#!/usr/bin/env python3
"""Laboratório de Vulnerabilidades Web — estudo LOCAL e defensivo.

Servidor web educacional que demonstra, em ambiente controlado e com
dados 100% fictícios, como algumas falhas web clássicas funcionam e —
principalmente — como se defender delas: cada lição mostra a versão
vulnerável e a versão corrigida lado a lado, com explicação e código
seguro.

Segurança do próprio laboratório:
- O servidor escuta EXCLUSIVAMENTE em 127.0.0.1 (este computador).
  Qualquer outro host é recusado: nunca exponha este laboratório na
  rede local nem na internet.
- Ele só sobe com o comando explícito ``--servir`` e a confirmação
  ``--entendi-que-e-local`` (ou digitando LOCAL no terminal).
- Não há banco de dados real, senhas reais nem coleta de credenciais:
  todos os usuários e dados são fictícios e vivem só na memória.
- A "SQL injection" é SIMULADA por lógica fictícia (sem SQL de verdade).

Use o que aprender aqui para DEFENDER sistemas seus ou com autorização
expressa. Nunca teste falhas em sites de terceiros sem permissão.

Somente biblioteca padrão do Python 3.10+. Nenhuma dependência externa.
"""

from __future__ import annotations

import argparse
import html
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HOST_PERMITIDO = "127.0.0.1"
AVISO_LOCAL = ("LABORATÓRIO LOCAL — aplicação intencionalmente vulnerável "
               "para estudo neste computador. Nunca exponha na rede nem "
               "na internet.")
AVISO_ETICO = (
    "USO ÉTICO: ferramenta educacional e defensiva, para estudar falhas "
    "web em laboratório local e aprender a corrigi-las. Nunca teste "
    "vulnerabilidades em sistemas de terceiros sem autorização expressa "
    "e documentada."
)

# Dados 100% fictícios (nenhuma pessoa, senha ou conta real).
USUARIOS_FICTICIOS = [
    {"id": 1, "nome": "Ana Exemplo", "perfil": "usuária fictícia nº 1",
     "dado_privado": "anotação fictícia da Ana"},
    {"id": 2, "nome": "Bruno Exemplo", "perfil": "usuário fictício nº 2",
     "dado_privado": "anotação fictícia do Bruno"},
    {"id": 3, "nome": "Carla Exemplo", "perfil": "usuária fictícia nº 3",
     "dado_privado": "anotação fictícia da Carla"},
]
# "Sessão" fictícia da lição de IDOR: você está logado como a usuária 1.
USUARIO_DA_SESSAO = 1

LICOES = [
    {
        "id": "xss-refletido",
        "titulo": "XSS refletido (Cross-Site Scripting)",
        "resumo": "Texto digitado pelo visitante é devolvido na página "
                  "sem escape, e o navegador o interpreta como HTML.",
        "falha": "Quando a aplicação monta a página colando a entrada do "
                 "usuário direto no HTML, quem controla a entrada "
                 "controla parte da página. Num site real isso pode "
                 "permitir executar código no navegador de outra pessoa "
                 "que abrir um link preparado.",
        "defesa": "Escape sempre a saída conforme o contexto (em HTML, "
                  "troque <, >, & e aspas pelas entidades), prefira "
                  "frameworks que escapam por padrão e adicione uma "
                  "Content-Security-Policy como camada extra.",
        "codigo_seguro": (
            "import html\n"
            "nome_seguro = html.escape(nome_digitado, quote=True)\n"
            "pagina = f'<p>Olá, {nome_seguro}!</p>'  # vira texto, não HTML"),
    },
    {
        "id": "sql-injection-simulada",
        "titulo": "SQL injection (simulada, sem banco real)",
        "resumo": "Consulta montada colando texto do usuário na frase SQL "
                  "versus consulta parametrizada. Aqui é só uma simulação "
                  "com lógica fictícia — não há SQL nem banco de dados.",
        "falha": "Se a aplicação monta a consulta concatenando o que o "
                 "usuário digitou, a entrada deixa de ser só um valor e "
                 "pode virar parte do comando. Nesta simulação, uma "
                 "entrada com aspas e lógica booleana faz a 'consulta "
                 "vulnerável' devolver todos os usuários fictícios.",
        "defesa": "Use consultas parametrizadas (placeholders) sempre: o "
                  "banco trata a entrada como valor, nunca como comando. "
                  "Complemente com usuário de banco com permissões "
                  "mínimas e mensagens de erro genéricas.",
        "codigo_seguro": (
            "# O '?' é um placeholder: o valor vai separado do comando.\n"
            "cursor.execute(\n"
            "    'SELECT id, nome FROM usuarios WHERE nome = ?',\n"
            "    (nome_digitado,),\n"
            ")"),
    },
    {
        "id": "idor-simulado",
        "titulo": "IDOR simulado (acesso direto a objeto)",
        "resumo": "Trocar o id na URL mostra o dado de outra pessoa quando "
                  "o servidor não confere se aquele objeto é seu.",
        "falha": "Estar logado não basta: se a página /perfil?id=2 entrega "
                 "o dado sem verificar o dono, qualquer usuário logado "
                 "enumera ids e lê dados alheios. Nesta lição a sua "
                 "'sessão' fictícia é a usuária 1.",
        "defesa": "Em toda requisição, confira no servidor se o objeto "
                  "pertence a quem está logado (autorização por objeto), "
                  "não só se há login. IDs difíceis de adivinhar ajudam, "
                  "mas não substituem essa conferência.",
        "codigo_seguro": (
            "perfil = buscar_perfil(id_pedido)\n"
            "if perfil is None or perfil.dono_id != sessao.usuario_id:\n"
            "    return responder_erro(403, 'Acesso negado.')\n"
            "return mostrar(perfil)"),
    },
    {
        "id": "cabecalhos-seguranca",
        "titulo": "Cabeçalhos de segurança HTTP",
        "resumo": "Resposta sem cabeçalhos de proteção versus resposta com "
                  "CSP, X-Content-Type-Options, proteção contra iframe e "
                  "Referrer-Policy.",
        "falha": "Sem esses cabeçalhos o navegador tem menos instruções "
                 "de defesa: a página pode ser embutida em iframe de "
                 "outro site (clickjacking), tipos de conteúdo podem "
                 "ser adivinhados e scripts têm mais liberdade.",
        "defesa": "Envie cabeçalhos de segurança em todas as respostas e "
                  "teste a política em modo report-only antes de "
                  "enrijecer. Compare as duas versões desta lição nas "
                  "ferramentas de desenvolvedor do navegador (aba Rede).",
        "codigo_seguro": (
            "Content-Security-Policy: default-src 'self'\n"
            "X-Content-Type-Options: nosniff\n"
            "X-Frame-Options: DENY\n"
            "Referrer-Policy: no-referrer"),
    },
]
LICOES_POR_ID = {licao["id"]: licao for licao in LICOES}

CABECALHOS_SEGUROS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


# --------------------------------------------------------------------------
# Lógica das lições (funções puras, fáceis de testar sem servidor)
# --------------------------------------------------------------------------

def xss_vulneravel(nome: str) -> str:
    """Versão vulnerável DE PROPÓSITO (só neste laboratório local)."""
    return f"<p>Olá, {nome}! (versão vulnerável: sem escape)</p>"


def xss_corrigido(nome: str) -> str:
    return (f"<p>Olá, {html.escape(nome, quote=True)}! "
            "(versão corrigida: com escape)</p>")


def sqli_simulada_vulneravel(termo: str) -> list[dict]:
    """Simula a consulta vulnerável SEM banco real.

    Imita o efeito clássico: uma entrada que 'fecha a aspa' e adiciona
    lógica booleana faz a busca devolver todo mundo. É uma encenação
    didática sobre dados fictícios, não uma consulta de verdade.
    """
    texto = termo.strip().lower()
    if "'" in texto and "or" in texto:
        return list(USUARIOS_FICTICIOS)
    return [u for u in USUARIOS_FICTICIOS
            if u["nome"].lower() == texto]


def sqli_simulada_corrigida(termo: str) -> list[dict]:
    """Versão 'parametrizada': a entrada é só um valor, comparação exata."""
    texto = termo.strip().lower()
    return [u for u in USUARIOS_FICTICIOS if u["nome"].lower() == texto]


def idor_vulneravel(id_pedido: int) -> dict | None:
    """Entrega qualquer perfil, sem conferir o dono (de propósito)."""
    return next((u for u in USUARIOS_FICTICIOS if u["id"] == id_pedido),
                None)


def idor_corrigido(id_pedido: int,
                   usuario_da_sessao: int = USUARIO_DA_SESSAO) -> dict | None:
    """Só entrega o perfil se ele pertencer a quem está 'logado'."""
    perfil = idor_vulneravel(id_pedido)
    if perfil is None or perfil["id"] != usuario_da_sessao:
        return None
    return perfil


# --------------------------------------------------------------------------
# Páginas HTML (todas com o aviso de laboratório local)
# --------------------------------------------------------------------------

def _pagina(titulo: str, corpo: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head><meta charset="utf-8"><title>{html.escape(titulo)} — Laboratório local</title></head>
<body>
<p style="background:#7f1d1d;color:#fff;padding:10px;font-weight:bold">
⚠️ {AVISO_LOCAL}</p>
<nav><a href="/">Início do laboratório</a></nav>
<h1>{html.escape(titulo)}</h1>
{corpo}
<hr>
<p><small>{AVISO_ETICO}</small></p>
</body>
</html>"""


def _bloco_licao(licao: dict, demonstracao: str) -> str:
    return f"""
<p>{html.escape(licao['resumo'])}</p>
<h2>Demonstração neste laboratório</h2>
{demonstracao}
<h2>Por que é uma falha</h2>
<p>{html.escape(licao['falha'])}</p>
<h2>Como se defender</h2>
<p>{html.escape(licao['defesa'])}</p>
<h2>Código seguro (exemplo)</h2>
<pre>{html.escape(licao['codigo_seguro'])}</pre>"""


def pagina_inicial() -> str:
    itens = "".join(
        f'<li><a href="/licao/{licao["id"]}">{html.escape(licao["titulo"])}'
        f'</a> — {html.escape(licao["resumo"])}</li>'
        for licao in LICOES)
    corpo = f"""
<p>Aplicação <strong>intencionalmente vulnerável</strong> para estudo de
defesa, rodando só neste computador (127.0.0.1), com dados 100% fictícios.
Cada lição mostra a versão vulnerável e a corrigida lado a lado.</p>
<h2>Lições</h2>
<ul>{itens}</ul>
<p>Estude, compare as versões e foque na correção: é ela que você vai
aplicar nos seus próprios sistemas.</p>"""
    return _pagina("Laboratório de Vulnerabilidades Web", corpo)


def _lista_usuarios(usuarios: list[dict]) -> str:
    if not usuarios:
        return "<p>(nenhum usuário fictício encontrado)</p>"
    itens = "".join(
        f"<li>#{u['id']} {html.escape(u['nome'])} — "
        f"{html.escape(u['perfil'])}</li>" for u in usuarios)
    return f"<ul>{itens}</ul>"


def pagina_licao(id_licao: str, parametros: dict) -> str | None:
    """Monta a página da lição ou None se a lição não existir."""
    licao = LICOES_POR_ID.get(id_licao)
    if licao is None:
        return None
    primeiro = lambda nome, padrao: parametros.get(nome, [padrao])[0]  # noqa: E731

    if id_licao == "xss-refletido":
        nome = primeiro("nome", "Visitante")
        demonstracao = f"""
<form method="get" action="/licao/xss-refletido">
  <label>Seu nome (fictício): <input name="nome" value="{html.escape(nome, quote=True)}"></label>
  <button type="submit">Enviar</button>
</form>
<p>Experimente enviar um marcador inofensivo como
<code>&lt;b&gt;teste&lt;/b&gt;</code> e compare: na versão vulnerável o
navegador interpreta o marcador como HTML; na corrigida ele aparece como
texto. Faça isso só aqui, neste laboratório.</p>
<h3>Versão vulnerável</h3>
{xss_vulneravel(nome)}
<h3>Versão corrigida</h3>
{xss_corrigido(nome)}"""
    elif id_licao == "sql-injection-simulada":
        termo = primeiro("usuario", "Ana Exemplo")
        consulta_encenada = (
            "SELECT id, nome FROM usuarios WHERE nome = '" + termo + "'")
        demonstracao = f"""
<form method="get" action="/licao/sql-injection-simulada">
  <label>Buscar usuário fictício: <input name="usuario" value="{html.escape(termo, quote=True)}"></label>
  <button type="submit">Buscar</button>
</form>
<p>Não há banco de dados aqui: a busca é uma simulação. A 'consulta'
encenada da versão vulnerável seria montada colando o texto digitado:</p>
<pre>{html.escape(consulta_encenada)}</pre>
<p>Nesta encenação, uma entrada que fecha a aspa e adiciona lógica
booleana (o padrão clássico estudado em aula) faz a versão vulnerável
devolver todos os usuários fictícios; a corrigida trata a entrada só
como valor e não encontra ninguém com esse nome.</p>
<h3>Versão vulnerável (simulada)</h3>
{_lista_usuarios(sqli_simulada_vulneravel(termo))}
<h3>Versão corrigida (parametrizada, simulada)</h3>
{_lista_usuarios(sqli_simulada_corrigida(termo))}"""
    elif id_licao == "idor-simulado":
        bruto = primeiro("id", "1")
        try:
            id_pedido = int(bruto)
        except ValueError:
            id_pedido = -1
        vulneravel = idor_vulneravel(id_pedido)
        corrigido = idor_corrigido(id_pedido)
        def mostrar(perfil):
            if perfil is None:
                return "<p>(perfil não encontrado ou acesso negado)</p>"
            return (f"<p>#{perfil['id']} {html.escape(perfil['nome'])} — "
                    f"dado privado: {html.escape(perfil['dado_privado'])}</p>")
        demonstracao = f"""
<p>Sua 'sessão' fictícia é a usuária <strong>1 (Ana Exemplo)</strong>.
Peça outro id e compare as versões:</p>
<ul>
  <li><a href="/licao/idor-simulado?id=1">/licao/idor-simulado?id=1</a> (o seu)</li>
  <li><a href="/licao/idor-simulado?id=2">/licao/idor-simulado?id=2</a> (de outra pessoa)</li>
  <li><a href="/licao/idor-simulado?id=3">/licao/idor-simulado?id=3</a> (de outra pessoa)</li>
</ul>
<h3>Versão vulnerável (sem conferir o dono) — id pedido: {id_pedido}</h3>
{mostrar(vulneravel)}
<h3>Versão corrigida (confere o dono) — id pedido: {id_pedido}</h3>
{mostrar(corrigido)}"""
    else:  # cabecalhos-seguranca
        demonstracao = """
<p>Compare as duas respostas nas ferramentas de desenvolvedor do
navegador (aba Rede → cabeçalhos da resposta):</p>
<ul>
  <li><a href="/cabecalhos/vulneravel">/cabecalhos/vulneravel</a> —
      sem cabeçalhos de segurança</li>
  <li><a href="/cabecalhos/corrigido">/cabecalhos/corrigido</a> —
      com CSP, X-Content-Type-Options, X-Frame-Options e Referrer-Policy</li>
</ul>"""
    return _pagina(licao["titulo"], _bloco_licao(licao, demonstracao))


def pagina_cabecalhos(corrigido: bool) -> str:
    if corrigido:
        corpo = ("<p>Esta resposta <strong>inclui</strong> os cabeçalhos de "
                 "segurança (veja na aba Rede do navegador).</p>"
                 f"<pre>{html.escape(chr(10).join(f'{k}: {v}' for k, v in CABECALHOS_SEGUROS.items()))}</pre>")
        titulo = "Cabeçalhos — versão corrigida"
    else:
        corpo = ("<p>Esta resposta <strong>não inclui</strong> cabeçalhos "
                 "de segurança de propósito, para você comparar com a "
                 "versão corrigida.</p>")
        titulo = "Cabeçalhos — versão vulnerável"
    corpo += '<p><a href="/licao/cabecalhos-seguranca">Voltar à lição</a></p>'
    return _pagina(titulo, corpo)


# --------------------------------------------------------------------------
# Servidor (somente 127.0.0.1)
# --------------------------------------------------------------------------

class Manipulador(BaseHTTPRequestHandler):
    server_version = "LaboratorioLocal/1.0"

    def log_message(self, formato, *args):  # silêncio: sem log de acesso
        pass

    def _responder(self, codigo: int, corpo_html: str,
                   cabecalhos_extras: dict | None = None) -> None:
        corpo = corpo_html.encode("utf-8")
        self.send_response(codigo)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(corpo)))
        for nome, valor in (cabecalhos_extras or {}).items():
            self.send_header(nome, valor)
        self.end_headers()
        self.wfile.write(corpo)

    def do_GET(self):  # noqa: N802 (nome exigido pela biblioteca padrão)
        partes = urlparse(self.path)
        parametros = parse_qs(partes.query)
        caminho = partes.path.rstrip("/") or "/"
        if caminho == "/":
            self._responder(200, pagina_inicial())
        elif caminho.startswith("/licao/"):
            pagina = pagina_licao(caminho.removeprefix("/licao/"), parametros)
            if pagina is None:
                self._responder(404, _pagina(
                    "Lição não encontrada",
                    "<p>Essa lição não existe neste laboratório.</p>"))
            else:
                self._responder(200, pagina)
        elif caminho == "/cabecalhos/vulneravel":
            self._responder(200, pagina_cabecalhos(corrigido=False))
        elif caminho == "/cabecalhos/corrigido":
            self._responder(200, pagina_cabecalhos(corrigido=True),
                            CABECALHOS_SEGUROS)
        else:
            self._responder(404, _pagina(
                "Página não encontrada",
                "<p>Endereço inexistente neste laboratório local.</p>"))


def validar_host(host: str) -> str:
    """Só aceita 127.0.0.1. Qualquer outro host é recusado."""
    if host != HOST_PERMITIDO:
        raise ValueError(
            f"host recusado: {host!r}. Este laboratório intencionalmente "
            f"vulnerável só pode escutar em {HOST_PERMITIDO} (este "
            "computador). Nunca exponha na rede local nem na internet.")
    return host


def criar_servidor(porta: int = 8000,
                   host: str = HOST_PERMITIDO) -> ThreadingHTTPServer:
    """Cria (sem iniciar) o servidor local. Porta 0 = porta efêmera."""
    validar_host(host)
    if not 0 <= porta <= 65535:
        raise ValueError(f"porta inválida: {porta}. Use de 0 a 65535 "
                         "(0 escolhe uma porta livre, útil em testes).")
    return ThreadingHTTPServer((host, porta), Manipulador)


def listar_licoes() -> str:
    linhas = ["Lições do Laboratório de Vulnerabilidades Web "
              "(local, dados fictícios):"]
    for numero, licao in enumerate(LICOES, start=1):
        linhas.append(f"  {numero}. [{licao['id']}] {licao['titulo']}")
        linhas.append(f"     {licao['resumo']}")
    linhas.append("")
    linhas.append("Para subir o laboratório neste computador:")
    linhas.append("  python3 src/main.py --servir --entendi-que-e-local")
    linhas.append(AVISO_LOCAL)
    return "\n".join(linhas)


# --------------------------------------------------------------------------
# Interface de linha de comando
# --------------------------------------------------------------------------

def criar_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="laboratorio-de-vulnerabilidades-web",
        description=(
            "Laboratório web LOCAL e intencionalmente vulnerável para "
            "estudar falhas (XSS refletido, SQL injection simulada, IDOR "
            "simulado e cabeçalhos de segurança) e suas correções, com "
            "dados 100% fictícios. Escuta somente em 127.0.0.1."),
        epilog=AVISO_LOCAL + " " + AVISO_ETICO,
    )
    parser.add_argument(
        "--listar-licoes", action="store_true",
        help="lista as lições e sai (não sobe servidor nenhum)")
    parser.add_argument(
        "--servir", action="store_true",
        help="sobe o laboratório em 127.0.0.1 (comando explícito; exige "
             "confirmação de entendimento local)")
    parser.add_argument(
        "--entendi-que-e-local", action="store_true",
        help="confirma que você entendeu que é um laboratório local que "
             "nunca deve ser exposto (alternativa: digitar LOCAL)")
    parser.add_argument(
        "--porta", type=int, default=8000, metavar="N",
        help="porta local do laboratório (padrão: 8000)")
    parser.add_argument(
        "--host", default=HOST_PERMITIDO, metavar="HOST",
        help=f"host de escuta (somente {HOST_PERMITIDO} é aceito; "
             "qualquer outro é recusado)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = criar_parser().parse_args(argv)

    if args.listar_licoes:
        print(listar_licoes())
        return 0

    if not args.servir:
        print("Nada foi iniciado. Use --listar-licoes para ver as lições "
              "ou --servir --entendi-que-e-local para subir o "
              "laboratório neste computador.\n" + AVISO_LOCAL,
              file=sys.stderr)
        return 2

    try:
        validar_host(args.host)
        if not 1 <= args.porta <= 65535:
            raise ValueError(f"porta inválida: {args.porta}. "
                             "Use de 1 a 65535.")
    except ValueError as erro:
        print(f"Erro: {erro}", file=sys.stderr)
        return 2

    # Confirmação de entendimento: flag ou digitar LOCAL no terminal.
    if not args.entendi_que_e_local:
        print(AVISO_LOCAL, file=sys.stderr)
        if not sys.stdin.isatty():
            print("Recusado: confirme com --entendi-que-e-local (ou rode "
                  "num terminal e digite LOCAL).", file=sys.stderr)
            return 2
        try:
            resposta = input("Digite LOCAL para confirmar que este "
                             "laboratório ficará só neste computador: ")
        except EOFError:
            resposta = ""
        if resposta.strip() != "LOCAL":
            print("Operação cancelada: confirmação LOCAL não recebida.",
                  file=sys.stderr)
            return 2

    try:
        servidor = criar_servidor(porta=args.porta, host=args.host)
    except OSError as erro:
        print(f"Erro ao abrir a porta {args.porta} em {args.host}: {erro}. "
              "Talvez ela já esteja em uso; tente --porta 8001.",
              file=sys.stderr)
        return 2

    print(f"⚠️  {AVISO_LOCAL}")
    print(f"Laboratório no ar em http://{HOST_PERMITIDO}:{args.porta}/ "
          "(somente neste computador). Ctrl+C para encerrar.")
    try:
        servidor.serve_forever()
    except KeyboardInterrupt:
        print("\nLaboratório encerrado.")
    finally:
        servidor.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
