"""
Questao 3 - Parte 1: Servidor TLS
==================================
Carrega certificado autoassinado (server.crt / server.key), escuta na
porta 8443, realiza o handshake TLS e exibe os comandos seguros recebidos.

Gere o certificado antes de rodar (uma unica vez):
    openssl req -x509 -newkey rsa:2048 -keyout server.key -out server.crt \
        -days 365 -nodes -subj "/CN=localhost"
"""

import socket
import ssl

HOST = "0.0.0.0"
PORT = 8443
CERT_FILE = "certs/server.crt"
KEY_FILE = "certs/server.key"


def main():
    contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    contexto.load_cert_chain(certfile=CERT_FILE, keyfile=KEY_FILE)
    # Endurecimento minimo: nao aceitar versoes obsoletas de TLS
    contexto.minimum_version = ssl.TLSVersion.TLSv1_2

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock_bruto:
        sock_bruto.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock_bruto.bind((HOST, PORT))
        sock_bruto.listen(5)
        print(f"[Servidor] Aguardando conexoes seguras em {HOST}:{PORT}...")

        with contexto.wrap_socket(sock_bruto, server_side=True) as servidor_tls:
            while True:
                try:
                    conexao, endereco = servidor_tls.accept()
                except ssl.SSLError as erro:
                    print(f"[Servidor] Falha no handshake TLS com um cliente: {erro}")
                    continue

                with conexao:
                    print(
                        f"[Servidor] Conexao TLS estabelecida com {endereco} "
                        f"(cifra: {conexao.cipher()})"
                    )
                    dados = conexao.recv(4096)
                    if dados:
                        mensagem = dados.decode("utf-8", errors="replace")
                        print(f"[Servidor] Comando Seguro Recebido: {mensagem}")
                        conexao.sendall(b"ACK")


if __name__ == "__main__":
    main()
