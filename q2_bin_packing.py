"""
Questao 2 - Alocacao de VMs em Servidores Fisicos (Bin Packing)
================================================================
Problema NP-completo resolvido via duas heuristicas gulosas:
  1. Next-Fit (NF)
  2. First-Fit Decreasing (FFD)

Nenhuma biblioteca de otimizacao pronta foi usada (sem scipy, sem
ortools); apenas estruturas basicas e logica implementada do zero.
"""

CAPACIDADE_SERVIDOR = 100  # GB de RAM maxima por servidor

VMS_SOLICITADAS = [
    48,
    12,
    35,
    22,
    17,
    65,
    8,
    42,
    53,
    29,
    14,
    38,
    47,
    19,
    25,
    61,
    33,
    9,
    55,
    23,
    44,
    16,
    50,
    31,
    11,
    28,
    58,
    41,
    13,
    37,
    62,
    21,
    45,
    18,
    26,
    52,
    34,
    7,
    49,
    20,
    39,
    15,
    57,
    32,
    12,
    27,
    54,
    43,
    10,
    36,
    60,
    24,
    46,
    16,
    22,
    51,
    30,
    8,
    40,
    25,
]


# Heuristica 1: Next-Fit
def next_fit(vms, capacidade: int):
    """Mantem apenas um servidor aberto por vez. Se a VM nao couber,
    fecha o servidor atual definitivamente e abre um novo."""
    servidores = [[]]
    ocupacao = [0]

    for vm in vms:
        atual = len(servidores) - 1
        if ocupacao[atual] + vm <= capacidade:
            servidores[atual].append(vm)
            ocupacao[atual] += vm
        else:
            servidores.append([vm])
            ocupacao.append(vm)

    return servidores, ocupacao


# Heuristica 2: First-Fit Decreasing
def first_fit_decreasing(vms, capacidade: int):
    """Ordena as VMs da maior para a menor; para cada VM, percorre os
    servidores ja abertos (na ordem em que foram criados) e a coloca no
    primeiro que tiver espaco. Se nenhum servir, abre um novo."""
    vms_ordenadas = sorted(vms, reverse=True)

    servidores = []
    ocupacao = []

    for vm in vms_ordenadas:
        alocado = False
        for i in range(len(servidores)):
            if ocupacao[i] + vm <= capacidade:
                servidores[i].append(vm)
                ocupacao[i] += vm
                alocado = True
                break
        if not alocado:
            servidores.append([vm])
            ocupacao.append(vm)

    return servidores, ocupacao


# Relatorio
def imprimir_relatorio(nome: str, servidores, ocupacao, capacidade: int):
    print(f"[Heuristica {nome}]")
    print(f"- Servidores utilizados: {len(servidores)} servidores")
    for i, (conteudo, ocup) in enumerate(zip(servidores, ocupacao), start=1):
        print(f"  Servidor {i}: {conteudo} (Total: {ocup}/{capacidade} GB)")
    print()


def main():
    soma_total = sum(VMS_SOLICITADAS)
    minimo_teorico = -(-soma_total // CAPACIDADE_SERVIDOR)  # ceil division

    print("=== RESULTADO DA ALOCACAO (HEURISTICAS) ===\n")
    print(
        f"Total de VMs: {len(VMS_SOLICITADAS)} | RAM total solicitada: {soma_total} GB"
    )
    print(f"Limite inferior teorico (otimo): {minimo_teorico} servidores\n")

    servidores_nf, ocup_nf = next_fit(VMS_SOLICITADAS, CAPACIDADE_SERVIDOR)
    imprimir_relatorio("Next-Fit", servidores_nf, ocup_nf, CAPACIDADE_SERVIDOR)

    servidores_ffd, ocup_ffd = first_fit_decreasing(
        VMS_SOLICITADAS, CAPACIDADE_SERVIDOR
    )
    imprimir_relatorio(
        "First-Fit Decreasing", servidores_ffd, ocup_ffd, CAPACIDADE_SERVIDOR
    )

    economia = len(servidores_nf) - len(servidores_ffd)
    print(
        f"Conclusao: A heuristica First-Fit Decreasing economizou {economia} "
        f"servidor(es) em relacao a Next-Fit "
        f"({len(servidores_nf)} -> {len(servidores_ffd)})."
    )

    # Validacao de integridade: nenhuma VM perdida, nenhum servidor estourado
    assert sum(len(s) for s in servidores_nf) == len(VMS_SOLICITADAS)
    assert sum(len(s) for s in servidores_ffd) == len(VMS_SOLICITADAS)
    assert all(o <= CAPACIDADE_SERVIDOR for o in ocup_nf)
    assert all(o <= CAPACIDADE_SERVIDOR for o in ocup_ffd)


if __name__ == "__main__":
    main()
