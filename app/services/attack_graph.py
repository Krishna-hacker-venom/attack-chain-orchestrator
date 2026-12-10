"""
app/services/attack_graph.py

NetworkX attack-graph builder (spec Module 4: build_attack_graph). Turns a chain's
ordered steps into a directed graph using each step's `dependency` field (falling
back to sequential edges), and exposes a Cytoscape-friendly summary for a frontend.
"""

import re
from typing import Any

import networkx as nx


def _dep_number(dependency) -> int | None:
    if not dependency:
        return None
    m = re.search(r"\d+", str(dependency))
    return int(m.group()) if m else None


def build_attack_graph(steps) -> nx.DiGraph:
    """Build a DiGraph. Node = step_number; edge = dependency (or sequential fallback)."""
    ordered = sorted(steps, key=lambda s: s.step_number)
    g = nx.DiGraph()
    for s in ordered:
        g.add_node(
            s.step_number,
            tool=s.tool,
            action=s.action,
            status=s.status.value if hasattr(s.status, "value") else s.status,
            payload=s.payload,
        )
    prev = None
    nums = {s.step_number for s in ordered}
    for s in ordered:
        dep = _dep_number(s.dependency)
        if dep is not None and dep in nums and dep != s.step_number:
            g.add_edge(dep, s.step_number, kind="dependency")
        elif prev is not None:
            g.add_edge(prev, s.step_number, kind="sequential")
        prev = s.step_number
    return g


def graph_summary(g: nx.DiGraph) -> dict[str, Any]:
    is_dag = nx.is_directed_acyclic_graph(g)
    topo = list(nx.topological_sort(g)) if is_dag else []
    roots = [n for n in g.nodes if g.in_degree(n) == 0]
    leaves = [n for n in g.nodes if g.out_degree(n) == 0]
    # Cytoscape.js elements format (nodes + edges) for the frontend.
    elements = {
        "nodes": [
            {"data": {"id": str(n), "label": f"{n}. {d.get('tool') or 'manual'}",
                      "tool": d.get("tool"), "status": d.get("status"),
                      "action": d.get("action")}}
            for n, d in g.nodes(data=True)
        ],
        "edges": [
            {"data": {"source": str(u), "target": str(v), "kind": d.get("kind")}}
            for u, v, d in g.edges(data=True)
        ],
    }
    return {
        "node_count": g.number_of_nodes(),
        "edge_count": g.number_of_edges(),
        "is_dag": is_dag,
        "topological_order": topo,
        "roots": roots,
        "leaves": leaves,
        "elements": elements,
    }
