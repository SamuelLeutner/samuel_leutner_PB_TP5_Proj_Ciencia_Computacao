"""
Questao 3 - Parte 2: Analisador de Trafego (sniffer.py)
=========================================================
Captura o trafego na interface de loopback filtrando "tcp port 8443",
extrai o payload de cada pacote TCP e tenta interpreta-lo como texto,
buscando ativamente pela string "AUTH_TOKEN" para PROVAR que o TLS
esta cifrando os dados (a busca deve falhar).

Requer privilegios de root/administrador.

Instalacao:
    pip install pcapy-ng

Execucao (root obrigatorio):
    sudo python3 questao3_sniffer.py
"""

import sys
import struct

import pcapy

INTERFACE = (
    "lo"  # "lo" no Linux, "lo0" no macOS, "\\Device\\NPF_Loopback" no Windows (Npcap)
)
FILTRO_BPF = "tcp port 8443"
TOKEN_ALVO = "AUTH_TOKEN"


def filtrar_imprimiveis(payload: bytes) -> str:
    """Converte o payload bruto em uma string apenas com caracteres
    imprimiveis ASCII, substituindo o resto por '.'"""
    return "".join(chr(b) if 32 <= b < 127 else "." for b in payload)


def extrair_payload_tcp(pacote: bytes):
    """Faz o parsing manual das camadas Ethernet/IP/TCP para extrair o
    payload da aplicacao. Retorna None se o pacote nao tiver payload TCP.
    """
    try:
        # --- Cabecalho Ethernet (14 bytes) ---
        eth_tipo = struct.unpack("!H", pacote[12:14])[0]
        offset = 14
        if eth_tipo != 0x0800:  # nao e IPv4
            return None

        # --- Cabecalho IP ---
        ip_header = pacote[offset : offset + 20]
        versao_ihl = ip_header[0]
        ihl = (versao_ihl & 0x0F) * 4  # tamanho do header IP em bytes
        protocolo = ip_header[9]
        if protocolo != 6:  # nao e TCP
            return None
        ip_total_len = struct.unpack("!H", ip_header[2:4])[0]

        offset += ihl

        # --- Cabecalho TCP ---
        tcp_header = pacote[offset : offset + 20]
        if len(tcp_header) < 20:
            return None
        data_offset = (tcp_header[12] >> 4) * 4  # tamanho do header TCP

        payload_inicio = offset + data_offset
        payload_fim = 14 + ip_total_len  # fim do datagrama IP
        payload = pacote[payload_inicio:payload_fim]

        return payload
    except (struct.error, IndexError):
        return None


def processar_pacote(header, pacote):
    payload = extrair_payload_tcp(pacote)
    if not payload:
        return

    print(f"[+] Pacote TCP Capturado! Tamanho: {header.getlen()} bytes.")
    print(f"[Dados Brutos do Payload]: {payload!r}")

    texto = filtrar_imprimiveis(payload)
    print(f"[Texto Convertido]: {texto}")

    if TOKEN_ALVO in texto:
        print(
            f"[!] ALERTA DE VAZAMENTO: padrao '{TOKEN_ALVO}' encontrado em texto claro!"
        )
    else:
        print(
            f"[-] Alerta: Padrao '{TOKEN_ALVO}' NAO encontrado. "
            f"Os dados estao devidamente cifrados via TLS."
        )
    print("-" * 60)


def main():
    print(f"[*] Iniciando captura na interface {INTERFACE} (Filtro: '{FILTRO_BPF}')...")
    try:
        capturador = pcapy.open_live(
            INTERFACE, 65536, True, 100
        )  # modo promiscuo, timeout 100ms
        capturador.setfilter(FILTRO_BPF)
    except pcapy.PcapError as erro:
        print(f"[ERRO] Nao foi possivel abrir a interface '{INTERFACE}': {erro}")
        print("       Confirme se esta executando como root/administrador.")
        sys.exit(1)

    try:
        capturador.loop(
            0, processar_pacote
        )  # 0 = captura indefinidamente (Ctrl+C para parar)
    except KeyboardInterrupt:
        print("\n[*] Captura interrompida pelo usuario.")


if __name__ == "__main__":
    main()
