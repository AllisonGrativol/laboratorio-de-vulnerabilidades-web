"""Testes do Laboratório de Vulnerabilidades Web.

O servidor de teste sobe só em 127.0.0.1, numa porta efêmera, e é sempre
encerrado ao fim de cada teste (nenhum servidor fica rodando).
"""

import contextlib
import http.client
import importlib.util
import io
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

CAMINHO = Path(__file__).resolve().parents[1] / "src" / "main.py"
spec = importlib.util.spec_from_file_location("lab_main", CAMINHO)
main_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(main_mod)


def rodar(argv):
    saida, erros = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(saida), contextlib.redirect_stderr(erros):
        codigo = main_mod.main(argv)
    return codigo, saida.getvalue(), erros.getvalue()


class TestLicoesLogica(unittest.TestCase):
    def test_quatro_licoes_completas(self):
        self.assertEqual(
            [licao["id"] for licao in main_mod.LICOES],
            ["xss-refletido", "sql-injection-simulada", "idor-simulado",
             "cabecalhos-seguranca"])
        for licao in main_mod.LICOES:
            for campo in ("titulo", "resumo", "falha", "defesa",
                          "codigo_seguro"):
                self.assertTrue(licao[campo], f"{licao['id']}.{campo}")

    def test_xss_vulneravel_vs_corrigido(self):
        marcador = "<b>teste</b>"
        self.assertIn(marcador, main_mod.xss_vulneravel(marcador))
        corrigido = main_mod.xss_corrigido(marcador)
        self.assertNotIn(marcador, corrigido)
        self.assertIn("&lt;b&gt;teste&lt;/b&gt;", corrigido)

    def test_sqli_simulada(self):
        # Busca normal encontra só a usuária fictícia pedida.
        self.assertEqual(
            [u["nome"] for u in
             main_mod.sqli_simulada_vulneravel("Ana Exemplo")],
            ["Ana Exemplo"])
        # Padrão clássico encenado: vulnerável devolve todos,
        # corrigida (parametrizada) não encontra ninguém.
        entrada = "' OR '1'='1"
        self.assertEqual(len(main_mod.sqli_simulada_vulneravel(entrada)), 3)
        self.assertEqual(main_mod.sqli_simulada_corrigida(entrada), [])

    def test_idor_vulneravel_vs_corrigido(self):
        self.assertEqual(main_mod.idor_vulneravel(2)["nome"], "Bruno Exemplo")
        self.assertIsNone(main_mod.idor_corrigido(2))  # sessão é a usuária 1
        self.assertEqual(main_mod.idor_corrigido(1)["nome"], "Ana Exemplo")
        self.assertIsNone(main_mod.idor_vulneravel(999))

    def test_paginas_tem_aviso_local(self):
        self.assertIn("LABORATÓRIO LOCAL", main_mod.pagina_inicial())
        for licao in main_mod.LICOES:
            pagina = main_mod.pagina_licao(licao["id"], {})
            self.assertIn("Nunca exponha", pagina)
            self.assertIn("Como se defender", pagina)
            self.assertIn("Código seguro", pagina)
        self.assertIsNone(main_mod.pagina_licao("nao-existe", {}))


class TestTravasDeSeguranca(unittest.TestCase):
    def test_host_diferente_e_recusado(self):
        for host in ("0.0.0.0", "192.168.0.10", "localhost", ""):
            with self.assertRaises(ValueError):
                main_mod.validar_host(host)
            with self.assertRaises(ValueError):
                main_mod.criar_servidor(porta=0, host=host)
        self.assertEqual(main_mod.validar_host("127.0.0.1"), "127.0.0.1")

    def test_sem_servir_nao_sobe_nada(self):
        codigo, _, erros = rodar([])
        self.assertEqual(codigo, 2)
        self.assertIn("--listar-licoes", erros)

    def test_servir_sem_confirmacao_e_recusado(self):
        with mock.patch.object(sys.stdin, "isatty", return_value=False):
            codigo, _, erros = rodar(["--servir", "--porta", "8765"])
        self.assertEqual(codigo, 2)
        self.assertIn("--entendi-que-e-local", erros)

    def test_servir_em_host_externo_e_recusado(self):
        codigo, _, erros = rodar(
            ["--servir", "--entendi-que-e-local", "--host", "0.0.0.0"])
        self.assertEqual(codigo, 2)
        self.assertIn("host recusado", erros)

    def test_porta_invalida(self):
        codigo, _, erros = rodar(
            ["--servir", "--entendi-que-e-local", "--porta", "70000"])
        self.assertEqual(codigo, 2)
        self.assertIn("porta inválida", erros)

    def test_listar_licoes_sem_servidor(self):
        codigo, saida, _ = rodar(["--listar-licoes"])
        self.assertEqual(codigo, 0)
        for licao in main_mod.LICOES:
            self.assertIn(licao["id"], saida)
        self.assertIn("LABORATÓRIO LOCAL", saida)

    def test_help_em_portugues_com_avisos(self):
        texto = main_mod.criar_parser().format_help()
        self.assertIn("USO ÉTICO", texto)
        self.assertIn("127.0.0.1", texto)
        self.assertIn("--entendi-que-e-local", texto)


class TestServidorLocal(unittest.TestCase):
    """Sobe em 127.0.0.1:porta-efêmera e encerra sempre (addCleanup)."""

    def setUp(self):
        self.servidor = main_mod.criar_servidor(porta=0)
        self.porta = self.servidor.server_address[1]
        self.thread = threading.Thread(
            target=self.servidor.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._encerrar)

    def _encerrar(self):
        self.servidor.shutdown()
        self.servidor.server_close()
        self.thread.join(timeout=5)
        self.assertFalse(self.thread.is_alive())

    def buscar(self, caminho):
        conexao = http.client.HTTPConnection("127.0.0.1", self.porta,
                                             timeout=5)
        try:
            conexao.request("GET", caminho)
            resposta = conexao.getresponse()
            corpo = resposta.read().decode("utf-8")
            return resposta.status, dict(resposta.getheaders()), corpo
        finally:
            conexao.close()

    def test_pagina_inicial_e_licoes(self):
        status, _, corpo = self.buscar("/")
        self.assertEqual(status, 200)
        self.assertIn("LABORATÓRIO LOCAL", corpo)
        for licao in main_mod.LICOES:
            status, _, corpo = self.buscar(f"/licao/{licao['id']}")
            self.assertEqual(status, 200, licao["id"])
            self.assertIn("Nunca exponha", corpo)

    def test_xss_refletido_na_pagina(self):
        status, _, corpo = self.buscar(
            "/licao/xss-refletido?nome=%3Cb%3Eteste%3C%2Fb%3E")
        self.assertEqual(status, 200)
        self.assertIn("<b>teste</b>", corpo)          # versão vulnerável
        self.assertIn("&lt;b&gt;teste", corpo)        # versão corrigida

    def test_idor_na_pagina(self):
        status, _, corpo = self.buscar("/licao/idor-simulado?id=2")
        self.assertEqual(status, 200)
        self.assertIn("anotação fictícia do Bruno", corpo)  # vulnerável
        self.assertIn("acesso negado", corpo)               # corrigida

    def test_cabecalhos_vulneravel_vs_corrigido(self):
        _, cabecalhos, _ = self.buscar("/cabecalhos/vulneravel")
        self.assertNotIn("Content-Security-Policy", cabecalhos)
        self.assertNotIn("X-Frame-Options", cabecalhos)
        _, cabecalhos, _ = self.buscar("/cabecalhos/corrigido")
        for nome in main_mod.CABECALHOS_SEGUROS:
            self.assertIn(nome, cabecalhos)

    def test_rota_inexistente_404(self):
        status, _, corpo = self.buscar("/nao-existe")
        self.assertEqual(status, 404)
        self.assertIn("LABORATÓRIO LOCAL", corpo)
        status, _, _ = self.buscar("/licao/nao-existe")
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()
