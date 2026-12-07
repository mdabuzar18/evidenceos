"""Graph Centrality, Patient-Zero & Lateral Movement Analyzer for EVIDENCEOS."""

from collections import defaultdict, deque
from typing import Any, Dict, List


class LateralMovementAnalyzer:
    """Computes PageRank, Betweenness Centrality, and Blast Radius over network relationships."""

    @staticmethod
    def analyze(entities: List[Any], relationships: List[Any]) -> Dict[str, Any]:
        id_to_label: Dict[str, str] = {}
        node_ids = set()
        for e in entities:
            eid = getattr(e, "id", None)
            ip = getattr(e, "ip_address", None) or getattr(e, "entity_value", None)
            label = str(ip or eid or "")
            if eid and label:
                id_to_label[str(eid)] = label
            if label:
                node_ids.add(label)

        adj: Dict[str, List[str]] = defaultdict(list)
        in_deg: Dict[str, int] = defaultdict(int)
        out_deg: Dict[str, int] = defaultdict(int)

        for rel in relationships:
            raw_src = str(getattr(rel, "src_ip", None) or getattr(rel, "source_entity_id", "") or "")
            raw_dst = str(getattr(rel, "dst_ip", None) or getattr(rel, "target_entity_id", "") or "")
            src = id_to_label.get(raw_src, raw_src)
            dst = id_to_label.get(raw_dst, raw_dst)
            if not src or not dst:
                continue
            node_ids.add(src)
            node_ids.add(dst)
            adj[src].append(dst)
            out_deg[src] += 1
            in_deg[dst] += 1

        nodes = sorted(node_ids)
        n = len(nodes)
        if n == 0:
            return {
                "node_count": 0,
                "edge_count": 0,
                "patient_zero": None,
                "pivot_hosts": [],
                "node_metrics": [],
            }

        # Power-iteration PageRank
        d = 0.85
        pr = {u: 1.0 / n for u in nodes}
        for _ in range(25):
            new_pr = {u: (1.0 - d) / n for u in nodes}
            dangling = sum(pr[u] for u in nodes if not adj[u])
            for u in nodes:
                new_pr[u] += d * (dangling / n)
                for v in adj[u]:
                    new_pr[v] += d * (pr[u] / len(adj[u]))
            pr = new_pr

        # Brandes Betweenness Centrality (directed)
        bc = {u: 0.0 for u in nodes}
        for s in nodes:
            stack = []
            pred: Dict[str, List[str]] = {w: [] for w in nodes}
            sigma = {w: 0.0 for w in nodes}
            sigma[s] = 1.0
            dist = {w: -1 for w in nodes}
            dist[s] = 0
            q = deque([s])
            while q:
                v = q.popleft()
                stack.append(v)
                for w in adj[v]:
                    if dist[w] < 0:
                        q.append(w)
                        dist[w] = dist[v] + 1
                    if dist[w] == dist[v] + 1:
                        sigma[w] += sigma[v]
                        pred[w].append(v)
            delta = {w: 0.0 for w in nodes}
            while stack:
                w = stack.pop()
                for v in pred[w]:
                    if sigma[w] > 0:
                        delta[v] += (sigma[v] / sigma[w]) * (1.0 + delta[w])
                if w != s:
                    bc[w] += delta[w]

        # Blast radius (BFS reachable nodes from each host)
        def _blast(start: str) -> int:
            seen = {start}
            q = deque([start])
            while q:
                u = q.popleft()
                for v in adj[u]:
                    if v not in seen:
                        seen.add(v)
                        q.append(v)
            return len(seen) - 1

        metrics = []
        for u in nodes:
            metrics.append({
                "node": u,
                "in_degree": in_deg[u],
                "out_degree": out_deg[u],
                "pagerank": round(pr[u], 4),
                "betweenness": round(bc[u], 4),
                "blast_radius": _blast(u),
            })

        metrics.sort(key=lambda m: (m["out_degree"], m["blast_radius"], m["pagerank"]), reverse=True)
        patient_zero = metrics[0]["node"] if metrics else None
        pivot_hosts = [m["node"] for m in sorted(metrics, key=lambda x: x["betweenness"], reverse=True) if m["betweenness"] > 0][:3]

        return {
            "node_count": n,
            "edge_count": sum(len(v) for v in adj.values()),
            "patient_zero": patient_zero,
            "pivot_hosts": pivot_hosts,
            "node_metrics": metrics,
        }
