import hashlib
import hmac
import secrets
import sqlite3
from contextlib import closing


DB_PATH = "banco_de_dados.db"
_ITERATIONS = 600_000
_SALT_BYTES = 16
_HASH_BYTES = 32
_DUMMY_SALT = b"\x00" * _SALT_BYTES


def hash_senha(senha):
    """Gera salt e hash PBKDF2-SHA256 para armazenar no cadastro."""
    if not isinstance(senha, str) or not senha or len(senha) > 1024:
        raise ValueError("A senha deve ser uma string de 1 a 1024 caracteres.")

    salt = secrets.token_bytes(_SALT_BYTES)
    digest = hashlib.pbkdf2_hmac(
        "sha256", senha.encode("utf-8"), salt, _ITERATIONS, dklen=_HASH_BYTES
    )
    return salt.hex(), digest.hex()


def fazer_login(usuario, senha):
    """Autentica sem interpolar entrada SQL e compara hash de senha."""
    if (
        not isinstance(usuario, str)
        or not usuario
        or len(usuario) > 256
        or not isinstance(senha, str)
        or not senha
        or len(senha) > 1024
    ):
        return "Acesso Negado"

    with closing(sqlite3.connect(DB_PATH, timeout=5)) as conexao:
        cursor = conexao.cursor()
        cursor.execute(
            "SELECT password_salt, password_hash "
            "FROM usuarios WHERE username = ? LIMIT 1",
            (usuario,),
        )
        registro = cursor.fetchone()

    usuario_encontrado = registro is not None
    if usuario_encontrado:
        try:
            salt = bytes.fromhex(registro[0])
            hash_armazenado = bytes.fromhex(registro[1])
            if len(salt) != _SALT_BYTES or len(hash_armazenado) != _HASH_BYTES:
                raise ValueError("Credencial armazenada inválida")
        except (TypeError, ValueError):
            usuario_encontrado = False
            salt = _DUMMY_SALT
            hash_armazenado = b"\x00" * _HASH_BYTES
    else:
        salt = _DUMMY_SALT
        hash_armazenado = b"\x00" * _HASH_BYTES

    hash_informado = hashlib.pbkdf2_hmac(
        "sha256", senha.encode("utf-8"), salt, _ITERATIONS, dklen=_HASH_BYTES
    )
    senha_valida = hmac.compare_digest(hash_informado, hash_armazenado)

    if usuario_encontrado and senha_valida:
        return "Acesso Permitido"
    return "Acesso Negado"
