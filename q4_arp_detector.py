"""
Questao 4 - Detector de ARP Spoofing (Man-in-the-Middle)
==========================================================
Parte 1: Network Scanner - mapeia IP -> MAC reais da rede via ARP Request
         em broadcast, construindo a "Tabela da Verdade".
Parte 2: Packet Sniffer  - escuta continuamente o trafego ARP e detecta
         se o MAC do Gateway mudou, ou se um mesmo MAC passa a responder
         por multiplos IPs (sinal classico de ARP Spoofing / MitM).

Requer privilegios de root/administrador e a biblioteca Scapy:
    pip install scapy

Execucao:
    sudo python3 questao4_arp_detector.py --rede 192.168.1.0/24 --gateway 192.168.1.1
"""

import argparse
import sys
import time
from collections import defaultdict

from scapy.all import ARP, Ether, srp, sniff, conf


# Parte 1: Network Scanner
def escanear_rede(faixa_cidr: str, timeout: int = 3) -> dict:
    """Envia ARP Requests em broadcast para a faixa informada e retorna
    um dicionario {ip: mac} com os hosts que responderam."""
    print(f"[*] Escaneando a rede {faixa_cidr} ...")

    pacote_arp = ARP(pdst=faixa_cidr)
    pacote_ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    pacote_completo = pacote_ether / pacote_arp

    respondidos, _nao_respondidos = srp(pacote_completo, timeout=timeout, verbose=False)

    tabela_verdade = {}
    for _enviado, recebido in respondidos:
        tabela_verdade[recebido.psrc] = recebido.hwsrc.lower()

    print(f"[+] {len(tabela_verdade)} dispositivo(s) encontrado(s):")
    for ip, mac in sorted(tabela_verdade.items()):
        print(f"    {ip:15s} -> {mac}")

    return tabela_verdade


# Parte 2: Detector de ARP Spoofing
class DetectorArpSpoofing:
    """Mantem a tabela de verdade obtida no scan inicial e analisa
    continuamente as ARP Replies que circulam na rede, alertando sobre
    inconsistencias (gateway falsificado ou um MAC reivindicando
    multiplos IPs)."""

    def __init__(self, tabela_verdade: dict, ip_gateway: str):
        self.tabela_verdade = tabela_verdade
        self.ip_gateway = ip_gateway
        self.mac_gateway_legitimo = tabela_verdade.get(ip_gateway)
        # mac -> conjunto de IPs que esse MAC ja reivindicou em runtime
        self.mac_para_ips = defaultdict(set)

        if not self.mac_gateway_legitimo:
            print(
                f"[AVISO] O IP do gateway ({ip_gateway}) nao respondeu no scan "
                f"inicial; a checagem de spoofing do gateway ficara desativada "
                f"ate que ele seja visto pela primeira vez."
            )

    def _checar_gateway_falsificado(self, ip_origem: str, mac_origem: str):
        if ip_origem != self.ip_gateway:
            return

        if self.mac_gateway_legitimo is None:
            # Primeira vez que vemos o gateway responder: fixamos como legitimo
            self.mac_gateway_legitimo = mac_origem
            print(f"[*] MAC legitimo do gateway fixado em runtime: {mac_origem}")
            return

        if mac_origem != self.mac_gateway_legitimo:
            print("=" * 60)
            print("[!!!] ALERTA DE ARP SPOOFING DETECTADO!")
            print(
                f"      O Gateway ({self.ip_gateway}) deveria ter MAC "
                f"{self.mac_gateway_legitimo}"
            )
            print(f"      mas uma resposta ARP chegou com o MAC {mac_origem}.")
            print("      Possivel ataque Man-in-the-Middle em andamento.")
            print("=" * 60)

    def _checar_mac_multiplos_ips(self, ip_origem: str, mac_origem: str):
        self.mac_para_ips[mac_origem].add(ip_origem)
        ips_reivindicados = self.mac_para_ips[mac_origem]

        if len(ips_reivindicados) > 1:
            print("=" * 60)
            print("[!!!] ALERTA: COMPORTAMENTO SUSPEITO DE ARP!")
            print(
                f"      O MAC {mac_origem} respondeu por multiplos IPs: "
                f"{sorted(ips_reivindicados)}"
            )
            print("      Isso e tipico de um atacante centralizando trafego (MitM).")
            print("=" * 60)

    def processar_pacote(self, pacote):
        # op=2 -> ARP Reply (is-at)
        if ARP not in pacote or pacote[ARP].op != 2:
            return

        ip_origem = pacote[ARP].psrc
        mac_origem = pacote[ARP].hwsrc.lower()

        self._checar_gateway_falsificado(ip_origem, mac_origem)
        self._checar_mac_multiplos_ips(ip_origem, mac_origem)


def monitorar_arp(detector: DetectorArpSpoofing, interface: str | None = None):
    print(
        "\n[*] Entrando em modo de escuta continua (filtro: arp). Ctrl+C para parar...\n"
    )
    sniff(filter="arp", prn=detector.processar_pacote, store=False, iface=interface)


# Execucao
def main():
    parser = argparse.ArgumentParser(description="Detector de ARP Spoofing")
    parser.add_argument("--rede", required=True, help="Faixa CIDR, ex: 192.168.1.0/24")
    parser.add_argument("--gateway", required=True, help="IP do gateway/roteador")
    parser.add_argument("--iface", default=None, help="Interface de rede (opcional)")
    args = parser.parse_args()

    if args.iface:
        conf.iface = args.iface

    tabela_verdade = escanear_rede(args.rede)

    if args.gateway not in tabela_verdade:
        print(f"[AVISO] Gateway {args.gateway} nao respondeu durante o scan inicial.")

    detector = DetectorArpSpoofing(tabela_verdade, args.gateway)

    try:
        monitorar_arp(detector, args.iface)
    except KeyboardInterrupt:
        print("\n[*] Monitoramento encerrado pelo usuario.")
        sys.exit(0)


if __name__ == "__main__":
    main()
