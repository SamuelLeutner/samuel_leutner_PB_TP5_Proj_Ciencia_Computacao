"""
Questao 5 - Automacao de Reconhecimento (Black Box Pentest)
==============================================================
Integra dnsrecon (via subprocess + parsing do JSON de saida) e Nmap
(via python-nmap) para mapear a superficie de ataque externa de um alvo
AUTORIZADO, gerando um relatorio estruturado em JSON e um resumo no
terminal.

ATENCAO - USO ETICO E LEGAL:
  So execute este script contra alvos para os quais voce tem autorizacao
  explicita por escrito, ou contra os alvos publicos de laboratorio
  mencionados no enunciado (scanme.nmap.org, zonetransfer.me) ou um
  ambiente local controlado via Docker. Rodar contra terceiros sem
  autorizacao e crime (Lei 12.737/2012 no Brasil, Computer Misuse Act
  no Reino Unido, CFAA nos EUA, etc).

Dependencias:
    
    apt-get install dnsrecon nmap        # ou: pip install dnsrecon

Execucao:
    sudo python3 questao5_recon_automation.py --alvo scanme.nmap.org
    sudo python3 questao5_recon_automation.py --alvo zonetransfer.me --pular-nmap
"""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

try:
    import nmap  # python-nmap
except ImportError:
    nmap = None


# Parte 1: dnsrecon
def verificar_binario(nome: str) -> bool:
    return shutil.which(nome) is not None


def executar_dnsrecon(alvo: str, timeout: int = 120) -> dict:
    if not verificar_binario("dnsrecon"):
        print("[ERRO] Binário 'dnsrecon' não encontrado no PATH.", file=sys.stderr)
        return {"erro": "dnsrecon_nao_instalado", "registros": []}

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        caminho_json = tmp.name

    comando = ["dnsrecon", "-d", alvo, "-j", caminho_json]

    # Busca dinâmica pela wordlist para evitar falha em distribuições diferentes
    caminhos_comuns = [
        Path("/usr/share/dnsrecon/subdomains-top1mil-5000.txt"),
        Path("/usr/share/wordlists/dnsrecon/subdomains-top1mil-5000.txt"),
        Path("/usr/share/seclists/Discovery/DNS/subdomains-top1mil-5000.txt"),
    ]

    wordlist_encontrada = next((c for c in caminhos_comuns if c.exists()), None)

    if wordlist_encontrada:
        comando.extend(["-t", "std,brt", "-D", str(wordlist_encontrada)])
    else:
        print(
            "[AVISO] Wordlist de subdomínios não encontrada no sistema. Executando apenas varredura padrão (-t std)."
        )
        comando.extend(["-t", "std"])

    try:
        resultado = subprocess.run(
            comando, capture_output=True, text=True, timeout=timeout
        )
        if resultado.returncode != 0:
            print(
                f"[AVISO] dnsrecon retornou codigo {resultado.returncode}: "
                f"{resultado.stderr.strip()[:300]}",
                file=sys.stderr,
            )

        caminho = Path(caminho_json)
        if caminho.exists() and caminho.stat().st_size > 0:
            with caminho.open() as f:
                registros = json.load(f)
        else:
            registros = []

        return {"erro": None, "registros": registros}

    except subprocess.TimeoutExpired:
        print(
            f"[ERRO] dnsrecon excedeu o timeout de {timeout}s para o alvo {alvo}.",
            file=sys.stderr,
        )
        return {"erro": "timeout", "registros": []}
    except FileNotFoundError:
        print("[ERRO] dnsrecon nao pode ser executado.", file=sys.stderr)
        return {"erro": "binario_nao_executavel", "registros": []}
    finally:
        Path(caminho_json).unlink(missing_ok=True)


def extrair_subdominios_e_ips(registros_dns: list) -> dict:
    """A partir da saida bruta do dnsrecon, separa registros MX e os
    hosts com IP resolvido (alvos para a Parte 2 / Nmap)."""
    mx = []
    hosts_com_ip = {}  # nome -> ip

    for registro in registros_dns:
        tipo = registro.get("type", "")
        if tipo == "MX":
            mx.append(registro)
        if "address" in registro and registro.get("name"):
            hosts_com_ip[registro["name"]] = registro["address"]

    return {"mx": mx, "hosts": hosts_com_ip}


# Parte 2: Nmap (top-100 portas, -sV, NSE --script=vuln)
def executar_nmap(alvo_ip: str) -> dict:
    """Roda o Nmap via python-nmap: top-100 portas, deteccao de versao
    de servico e scripts NSE da categoria 'vuln'. Trata host offline /
    firewall bloqueando ping com a flag -Pn."""
    if nmap is None:
        print(
            "[ERRO] python-nmap nao instalado. Rode: pip install python-nmap",
            file=sys.stderr,
        )
        return {}

    scanner = nmap.PortScanner()
    argumentos = "-Pn --top-ports 100 -sV --script=vuln"

    try:
        scanner.scan(hosts=alvo_ip, arguments=argumentos)
    except nmap.PortScannerError as erro:
        print(
            f"[ERRO] Falha ao executar o Nmap contra {alvo_ip}: {erro}", file=sys.stderr
        )
        return {}

    hosts_encontrados = scanner.all_hosts()
    if not hosts_encontrados:
        print(
            f"[AVISO] Nmap não encontrou hosts responsivos para {alvo_ip}.",
            file=sys.stderr,
        )
        return {}

    # Como o alvo_ip pode ser um domínio, pegamos o IP real resolvido pelo Nmap
    ip_resolvido = hosts_encontrados[0]
    return scanner[ip_resolvido]


def formatar_resultado_nmap(host_ip: str, hostname: str, dados_host: dict) -> str:
    linhas = [
        "-" * 50,
        f"Hospedeiro: {host_ip} ({hostname or 'sem hostname'})",
        "-" * 50,
    ]

    if "tcp" not in dados_host:
        linhas.append("Nenhuma porta TCP aberta encontrada no top-100.")
        return "\n".join(linhas)

    for porta, info in sorted(dados_host["tcp"].items()):
        estado = info.get("state", "desconhecido")
        servico = info.get("product", info.get("name", "desconhecido"))
        versao = info.get("version", "")
        linhas.append(
            f"Porta: {porta}/TCP -> Status: {estado.upper()} | "
            f"Servico: {servico} {versao}".rstrip()
        )

        script_results = info.get("script", {})
        for nome_script, saida in script_results.items():
            primeira_linha = saida.strip().splitlines()[0] if saida.strip() else ""
            linhas.append(f"  -> [NSE {nome_script}]: {primeira_linha}")

    return "\n".join(linhas)


# Execucao / Relatorio
def main():
    parser = argparse.ArgumentParser(description="Automacao de recon (dnsrecon + nmap)")
    parser.add_argument("--alvo", required=True, help="Dominio alvo (autorizado)")
    parser.add_argument(
        "--pular-nmap",
        action="store_true",
        help="Roda apenas a fase de DNS, sem varredura de portas",
    )
    parser.add_argument(
        "--saida", default="relatorio_recon.json", help="Arquivo JSON de saida"
    )
    args = parser.parse_args()

    print("=" * 50)
    print("RELATORIO AUTOMATIZADO DE SUPERFICIE DE ATAQUE")
    print("=" * 50)
    print(f"\n[+] Alvo analisado: {args.alvo}\n")

    # --- Parte 1: DNS ---
    resultado_dns = executar_dnsrecon(args.alvo)
    extraido = extrair_subdominios_e_ips(resultado_dns["registros"])

    print("[1] RESULTADOS DNS (dnsrecon):")
    if extraido["mx"]:
        for registro in extraido["mx"]:
            print(f"  - Servidor de E-mail (MX): {registro.get('exchange', '?')}")
    else:
        print("  - Nenhum registro MX encontrado (ou dnsrecon indisponivel).")

    print("  - Subdominios/hosts descobertos:")
    for nome, ip in extraido["hosts"].items():
        print(f"    * {nome} [IP: {ip}]")

    relatorio_final = {
        "alvo": args.alvo,
        "dns": resultado_dns,
        "nmap": {},
    }

    # --- Parte 2: Nmap ---
    if not args.pular_nmap:
        print("\n[2] RESULTADOS DA VARREDURA (Nmap + NSE):")
        alvos_para_scan = extraido["hosts"] or {args.alvo: args.alvo}

        for nome_host, ip in alvos_para_scan.items():
            dados_host = executar_nmap(ip)
            if dados_host:
                print(formatar_resultado_nmap(ip, nome_host, dados_host))
                relatorio_final["nmap"][ip] = dados_host
    else:
        print("\n[2] Varredura Nmap pulada (--pular-nmap).")

    # --- Persistencia ---
    caminho_saida = Path(args.saida)
    with caminho_saida.open("w") as f:
        json.dump(relatorio_final, f, indent=2, default=str)

    print(f"\n[+] Arquivo contendo o log completo salvo em: {caminho_saida.resolve()}")


if __name__ == "__main__":
    main()
