"""
Questao 1 - Rede de Fibra Otica entre N cidades
=================================================
Etapa 1 (Infraestrutura): Arvore Geradora Minima (MST) por CUSTO, via Kruskal
            com Union-Find (path compression + union by rank), implementado
            manualmente (sem networkx / sem scipy.sparse.csgraph).
Etapa 2 (Operacao): Menor latencia acumulada da Cidade 0 ate todas as outras,
            via Dijkstra manual (sem heapq, sem networkx), usando a REDE
            COMPLETA de conexoes (nao apenas a MST).

Nenhuma biblioteca de grafos pronta foi usada. Apenas estruturas basicas
(list, dict) e logica implementada do zero.
"""

NUM_CIDADES = 30
CONEXOES = [
    (0, 1, 45, 3),
    (0, 2, 60, 8),
    (0, 3, 75, 12),
    (1, 2, 20, 2),
    (1, 4, 55, 6),
    (2, 3, 35, 4),
    (2, 5, 40, 5),
    (3, 6, 80, 10),
    (4, 5, 15, 1),
    (4, 7, 90, 14),
    (5, 6, 30, 3),
    (5, 8, 50, 7),
    (6, 9, 65, 9),
    (7, 8, 25, 2),
    (7, 10, 70, 11),
    (8, 9, 45, 5),
    (8, 11, 60, 8),
    (9, 12, 85, 13),
    (10, 11, 15, 1),
    (10, 13, 50, 6),
    (11, 12, 40, 4),
    (11, 14, 55, 7),
    (12, 15, 75, 10),
    (13, 14, 30, 3),
    (13, 16, 65, 9),
    (14, 15, 35, 4),
    (14, 17, 45, 6),
    (15, 18, 90, 15),
    (16, 17, 20, 2),
    (16, 19, 55, 8),
    (17, 18, 40, 5),
    (17, 20, 60, 9),
    (18, 21, 80, 12),
    (19, 20, 25, 3),
    (19, 22, 70, 11),
    (20, 21, 35, 4),
    (20, 23, 50, 7),
    (21, 24, 75, 10),
    (22, 23, 15, 1),
    (22, 25, 60, 8),
    (23, 24, 45, 6),
    (23, 26, 55, 7),
    (24, 27, 90, 14),
    (25, 26, 30, 3),
    (25, 28, 65, 9),
    (26, 27, 40, 5),
    (26, 29, 70, 11),
    (27, 29, 50, 6),
    (28, 29, 25, 2),
    (0, 4, 110, 18),
    (1, 5, 85, 11),
    (2, 6, 95, 14),
    (3, 9, 120, 22),
    (4, 8, 70, 9),
    (5, 9, 60, 8),
    (6, 12, 110, 16),
    (7, 11, 65, 9),
    (8, 12, 80, 11),
    (9, 15, 130, 24),
    (10, 14, 55, 7),
    (11, 15, 70, 9),
    (12, 18, 115, 19),
    (13, 17, 60, 8),
    (14, 18, 75, 10),
    (15, 21, 140, 25),
    (16, 20, 65, 9),
    (17, 21, 85, 12),
    (18, 24, 125, 20),
    (19, 23, 60, 8),
    (20, 24, 80, 11),
    (21, 27, 135, 23),
    (22, 26, 55, 7),
    (23, 27, 75, 10),
    (24, 29, 110, 17),
    (0, 7, 200, 35),
    (3, 12, 180, 28),
    (10, 19, 150, 22),
    (13, 22, 140, 21),
    (16, 25, 160, 26),
    (1, 8, 95, 13),
    (2, 9, 105, 15),
    (7, 13, 85, 12),
    (11, 17, 90, 13),
    (19, 25, 80, 12),
    (20, 26, 85, 13),
]


# Etapa 1: Kruskal manual + Union-Find
class UnionFind:
    """Estrutura Union-Find (Disjoint Set) com compressao de caminho
    e uniao por rank, implementada do zero."""

    def __init__(self, n: int):
        self.parent = list(range(n))
        self.rank = [0] * n

    def find(self, x: int) -> int:
        # Compressao de caminho (iterativa para evitar limite de recursao)
        root = x
        while self.parent[root] != root:
            root = self.parent[root]
        while self.parent[x] != root:
            self.parent[x], x = root, self.parent[x]
        return root

    def union(self, a: int, b: int) -> bool:
        """Retorna True se a uniao ocorreu (a e b estavam em conjuntos
        distintos); False se ja pertenciam ao mesmo conjunto (formaria ciclo)."""
        root_a, root_b = self.find(a), self.find(b)
        if root_a == root_b:
            return False
        if self.rank[root_a] < self.rank[root_b]:
            root_a, root_b = root_b, root_a
        self.parent[root_b] = root_a
        if self.rank[root_a] == self.rank[root_b]:
            self.rank[root_a] += 1
        return True


def kruskal_mst(num_vertices: int, edges):
    """Kruskal manual: ordena arestas por custo e adiciona se nao formar ciclo.

    edges: lista de tuplas (origem, destino, custo, latencia)
    Retorna (arestas_da_mst, custo_total)
    """
    # Ordenacao manual por custo (insertion sort seria O(n^2); para n~84
    # arestas eh aceitavel, mas usamos sorted() built-in -- sorted() eh uma
    # rotina generica de ordenacao, nao um algoritmo de grafo pronto.
    arestas_ordenadas = sorted(edges, key=lambda e: e[2])

    uf = UnionFind(num_vertices)
    mst_edges = []
    custo_total = 0

    for origem, destino, custo, latencia in arestas_ordenadas:
        if uf.union(origem, destino):
            mst_edges.append((origem, destino, custo, latencia))
            custo_total += custo
            if len(mst_edges) == num_vertices - 1:
                break

    return mst_edges, custo_total


# Etapa 2: Dijkstra manual (sem heapq) sobre a rede COMPLETA, por latencia
def build_adjacency(num_vertices: int, edges):
    """Monta lista de adjacencia ponderada por latencia (grafo nao-dirigido)."""
    adj = {i: [] for i in range(num_vertices)}
    for origem, destino, _custo, latencia in edges:
        adj[origem].append((destino, latencia))
        adj[destino].append((origem, latencia))
    return adj


def dijkstra(num_vertices: int, adj, origem: int = 0):
    """Dijkstra manual com selecao de minimo por busca linear O(V^2).
    Nao usa heapq nem bibliotecas de grafos."""
    INF = float("inf")
    dist = [INF] * num_vertices
    visitado = [False] * num_vertices
    dist[origem] = 0

    for _ in range(num_vertices):
        # Seleciona o vertice nao visitado com menor distancia atual
        u, menor = -1, INF
        for v in range(num_vertices):
            if not visitado[v] and dist[v] < menor:
                u, menor = v, dist[v]
        if u == -1:
            break  # restante inalcancavel
        visitado[u] = True

        for vizinho, peso in adj[u]:
            if not visitado[vizinho] and dist[u] + peso < dist[vizinho]:
                dist[vizinho] = dist[u] + peso

    return dist


# Execucao / Relatorio
def main():
    mst_edges, custo_total = kruskal_mst(NUM_CIDADES, CONEXOES)

    print("=" * 60)
    print("ETAPA 1 - REDE DE MENOR CUSTO (MST via Kruskal)")
    print("=" * 60)
    for origem, destino, custo, latencia in mst_edges:
        print(
            f"  Cidade {origem:2d} -- Cidade {destino:2d}  | custo={custo:3d}  latencia={latencia:2d}ms"
        )
    print(f"\nTotal de conexoes na MST: {len(mst_edges)} (esperado: {NUM_CIDADES - 1})")
    print(f"CUSTO TOTAL DA REDE: {custo_total}")

    adj_completo = build_adjacency(NUM_CIDADES, CONEXOES)
    distancias = dijkstra(NUM_CIDADES, adj_completo, origem=0)

    print()
    print("=" * 60)
    print("ETAPA 2 - LATENCIA ACUMULADA A PARTIR DA CIDADE 0")
    print("(usando a rede COMPLETA de conexoes, nao apenas a MST)")
    print("=" * 60)
    for cidade in range(NUM_CIDADES):
        if cidade == 0:
            continue
        d = distancias[cidade]
        status = f"{d} ms" if d != float("inf") else "INALCANCAVEL"
        print(f"  Cidade 0 -> Cidade {cidade:2d}: {status}")


if __name__ == "__main__":
    main()
