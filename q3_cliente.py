"""
Questao 3 - Parte 1: Cliente TLS
=================================
Conecta-se ao servidor na porta 8443 estabelecendo o canal TLS e envia
um comando estruturado cifrado.
"""

import socket
import ssl

HOST = "127.0.0.1"
PORT = 8443
CERT_FILE = "certs/server.crt"  # usado para validar o cert autoassinado
MENSAGEM = "AUTH_TOKEN:XYZ123:CMD:REBOOT_SERVER"


def main():
    contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # Certificado autoassinado: carregamos seu proprio CA para validar
    # (em producao, usar contexto.load_verify_locations apontando para a
    # CA real; NUNCA usar check_hostname=False / CERT_NONE em producao).
    contexto.load_verify_locations(cafile=CERT_FILE)
    contexto.check_hostname = False  # cert gerado para CN=localhost, sem SAN

    with socket.create_connection((HOST, PORT)) as sock_bruto:
        with contexto.wrap_socket(sock_bruto, server_hostname=HOST) as cliente_tls:
            print(f"[Cliente] Canal TLS estabelecido (cifra: {cliente_tls.cipher()})")
            cliente_tls.sendall(MENSAGEM.encode("utf-8"))
            resposta = cliente_tls.recv(1024)
            print(f"[Cliente] Resposta do servidor: {resposta.decode()}")


if __name__ == "__main__":
    main()
