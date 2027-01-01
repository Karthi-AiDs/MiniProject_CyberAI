from __future__ import annotations

from typing import Any

import networkx as nx
import plotly.graph_objects as go
import streamlit as st

from api_client import render_sidebar_connection

st.set_page_config(
    page_title="CyberSentinel — Attack Analysis",
    layout="wide",
)

render_sidebar_connection()
st.title("Attack Analysis & Propagation Graph")

result: dict[str, Any] | None = st.session_state.get("selected_result")
if result is None:
    st.info("No simulation run found in session. Run a scenario on the **Attack Simulation** page first.")
    st.stop()

st.caption(f"Scenario: **{result['scenario_id']}** — {result['title']}")

blast = result.get("blast_radius") or {}
c1, c2, c3, c4 = st.columns(4)
c1.metric("Risk Score", f"{float(result.get('risk_score') or 0.0):.1f}", result.get("risk_level") or "NONE")
c2.metric("Propagation Paths", result.get("propagation_paths_count", 0))
c3.metric("Blast-Radius Nodes", blast.get("affected_count", 0))
c4.metric("Sensitive Targets", blast.get("sensitive_target_count", 0))

graph_data: dict[str, Any] | None = result.get("graph")
if graph_data and graph_data.get("nodes"):
    st.subheader("Security Graph: Configured Topology vs. Potential Attack Paths")
    st.caption(graph_data.get("edge_semantics_note", ""))

    nx_graph = nx.DiGraph()
    node_lookup: dict[str, dict[str, Any]] = {}
    for node in graph_data.get("nodes", []):
        nid = node["node_id"]
        node_lookup[nid] = node
        nx_graph.add_node(nid)
    for edge in graph_data.get("edges", []):
        nx_graph.add_edge(edge["source_id"], edge["target_id"])

    pos = nx.spring_layout(nx_graph, seed=42, k=0.9)

    def _edge_trace(kind: str, name: str, color: str, dash: str) -> go.Scatter:
        ex: list[float | None] = []
        ey: list[float | None] = []
        for edge in graph_data.get("edges", []):
            if edge.get("edge_kind") != kind:
                continue
            src, dst = edge["source_id"], edge["target_id"]
            if src in pos and dst in pos:
                ex.extend([pos[src][0], pos[dst][0], None])
                ey.extend([pos[src][1], pos[dst][1], None])
        return go.Scatter(
            x=ex,
            y=ey,
            mode="lines",
            name=name,
            line={"width": 2 if kind == "POTENTIAL_ATTACK_PATH_EDGE" else 1.5, "color": color, "dash": dash},
            hoverinfo="none",
        )

    type_colors = {
        "AGENT": "#2563eb",
        "TOOL": "#0891b2",
        "SERVICE": "#7c3aed",
        "RESOURCE": "#d97706",
    }

    node_x, node_y, node_text, node_hover, node_color = [], [], [], [], []
    for nid, node in node_lookup.items():
        if nid not in pos:
            continue
        node_x.append(pos[nid][0])
        node_y.append(pos[nid][1])
        node_text.append(node.get("name") or nid)
        node_hover.append(
            f"{node.get('name')} ({nid})<br>Type: {node.get('node_type')}<br>"
            f"Status: {node.get('status')}<br>Primary Source: {node.get('is_primary_source')}"
        )
        color = "#dc2626" if node.get("is_primary_source") else type_colors.get(node.get("node_type", ""), "#475569")
        node_color.append(color)

    node_trace = go.Scatter(
        x=node_x,
        y=node_y,
        mode="markers+text",
        text=node_text,
        textposition="top center",
        hovertext=node_hover,
        hoverinfo="text",
        name="Entities",
        marker={"size": 18, "color": node_color, "line": {"width": 1.5, "color": "#ffffff"}},
    )

    fig = go.Figure(
        data=[
            _edge_trace("CONFIGURED_RELATIONSHIP", "Configured Relationship", "#64748b", "solid"),
            _edge_trace("POTENTIAL_ATTACK_PATH_EDGE", "Potential Attack Path (Analytical)", "#ef4444", "dash"),
            node_trace,
        ],
        layout=go.Layout(
            showlegend=True,
            hovermode="closest",
            margin={"l": 10, "r": 10, "t": 10, "b": 10},
            xaxis={"showgrid": False, "zeroline": False, "showticklabels": False},
            yaxis={"showgrid": False, "zeroline": False, "showticklabels": False},
            height=520,
        ),
    )
    st.plotly_chart(fig, use_container_width=True)

paths = result.get("propagation_paths", [])
if paths:
    st.subheader("Potential Propagation Paths")
    st.dataframe(paths, use_container_width=True, hide_index=True)

sources = result.get("threat_sources", [])
if sources:
    st.subheader("Per-Source Attribution")
    st.dataframe(sources, use_container_width=True, hide_index=True)
