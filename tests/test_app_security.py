import os
import sqlite3
import tempfile
import unittest

from agent import app


class TestLoginSecurity(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_cwd = os.getcwd()
        os.chdir(self.temp_dir.name)
        conexao = sqlite3.connect("banco_de_dados.db")
        try:
            conexao.execute(
                "CREATE TABLE usuarios "
                "(username TEXT, password_salt TEXT, password_hash TEXT)"
            )
            salt, digest = app.hash_senha("senha-correta")
            conexao.execute(
                "INSERT INTO usuarios "
                "(username, password_salt, password_hash) VALUES (?, ?, ?)",
                ("aluna", salt, digest),
            )
            conexao.commit()
        finally:
            conexao.close()

    def tearDown(self):
        os.chdir(self.original_cwd)
        self.temp_dir.cleanup()

    def test_sql_injection_does_not_authenticate(self):
        resultado = app.fazer_login("' OR 1=1 -- ", "senha-qualquer")

        self.assertEqual("Acesso Negado", resultado)

    def test_valid_password_authenticates(self):
        resultado = app.fazer_login("aluna", "senha-correta")

        self.assertEqual("Acesso Permitido", resultado)

    def test_wrong_password_is_denied(self):
        self.assertEqual("Acesso Negado", app.fazer_login("aluna", "incorreta"))


if __name__ == "__main__":
    unittest.main()
