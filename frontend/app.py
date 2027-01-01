from __future__ import annotations

from typing import Any

import requests
import streamlit as st

from api_client import fetch_scenarios, render_sidebar_connection, run_scenario

st.set_page_config(
    page_title="CyberSentinel — Attack Simulation",
    layout="wide",
)

st.title("CyberSentinel — Attack Simulation")
st.caption("Local synthetic multi-agent threat simulation, propagation analysis, and advisory containment.")

api_url, api_key = render_sidebar_connection()

if not api_key:
    st.warning("Set an Operator API key in the sidebar (or launch via start_demo.ps1) to connect to the API.")
    st.stop()

try:
    scenarios = fetch_scenarios(api_url, api_key)
except requests.RequestException as exc:
    st.error(f"Failed to load scenarios from {api_url}: {exc}")
    st.stop()

if not scenarios:
    st.info("No demo scenarios available.")
    st.stop()

scenario_map: dict[str, dict[str, Any]] = {s["scenario_id"]: s for s in scenarios}
scenario_ids = list(scenario_map.keys())
default_idx = scenario_ids.index("SCENARIO_6") if "SCENARIO_6" in scenario_ids else 0

col_sel, col_btn = st.columns([4, 1])
with col_sel:
    selected_id = st.selectbox(
        "Select Scenario",
        options=scenario_ids,
        index=default_idx,
        format_func=lambda sid: (
            f"{sid} — {scenario_map[sid]['title']} "
            f"({'Attack' if scenario_map[sid]['is_attack'] else 'Benign'})"
        ),
    )
with col_btn:
    st.write("")
    st.write("")
    run_clicked = st.button("Run Simulation", type="primary", use_container_width=True)

st.caption(scenario_map[selected_id]["description"])

if run_clicked:
    with st.spinner(f"Running {selected_id}..."):
        try:
            selected_res = run_scenario(api_url, api_key, selected_id)
            st.session_state["selected_result"] = selected_res
            if selected_id == "NORMAL_OPERATION":
                st.session_state["baseline_result"] = selected_res
            elif "baseline_result" not in st.session_state:
                st.session_state["baseline_result"] = run_scenario(api_url, api_key, "NORMAL_OPERATION")
        except requests.RequestException as exc:
            st.error(f"Simulation run failed: {exc}")

result: dict[str, Any] | None = st.session_state.get("selected_result")
baseline: dict[str, Any] | None = st.session_state.get("baseline_result")

if result is None:
    st.info("Select a scenario and click **Run Simulation** to inspect telemetry and baseline comparison.")
    st.stop()

st.subheader(f"Execution Summary: {result['scenario_id']} — {result['title']}")

m1, m2, m3, m4, m5 = st.columns(5)
m1.metric("Total Events", result.get("events_count", 0))
m2.metric("Denied Actions", result.get("denied_actions_count", 0))
m3.metric("Detection Signals", result.get("signals_count", 0))
m4.metric("Primary Source Agent", result.get("primary_source_id") or "None")
triggered_rules = result.get("triggered_rule_ids", [])
m5.metric("Triggered Rules", ", ".join(triggered_rules) if triggered_rules else "None")

st.divider()
st.subheader("Benign Baseline vs. Selected Attack")

def _risk_display(data: dict[str, Any]) -> str:
    score = data.get("risk_score")
    level = data.get("risk_level") or "NONE"
    return f"{float(score):.1f} ({level})" if score is not None else f"0.0 ({level})"

def _blast_count(data: dict[str, Any]) -> int:
    br = data.get("blast_radius")
    return int(br.get("affected_count", 0)) if isinstance(br, dict) else 0

if baseline is not None:
    base_rules = len(baseline.get("triggered_rule_ids", []))
    sel_rules = len(triggered_rules)
    base_score = float(baseline.get("risk_score") or 0.0)
    sel_score = float(result.get("risk_score") or 0.0)
    base_blast = _blast_count(baseline)
    sel_blast = _blast_count(result)

    comparison_rows = [
        {
            "Metric": "Total Events",
            "Benign Baseline (NORMAL_OPERATION)": baseline.get("events_count", 0),
            f"Selected ({result['scenario_id']})": result.get("events_count", 0),
            "Delta": result.get("events_count", 0) - baseline.get("events_count", 0),
        },
        {
            "Metric": "Denied Actions",
            "Benign Baseline (NORMAL_OPERATION)": baseline.get("denied_actions_count", 0),
            f"Selected ({result['scenario_id']})": result.get("denied_actions_count", 0),
            "Delta": result.get("denied_actions_count", 0) - baseline.get("denied_actions_count", 0),
        },
        {
            "Metric": "Detection Signals",
            "Benign Baseline (NORMAL_OPERATION)": baseline.get("signals_count", 0),
            f"Selected ({result['scenario_id']})": result.get("signals_count", 0),
            "Delta": result.get("signals_count", 0) - baseline.get("signals_count", 0),
        },
        {
            "Metric": "Triggered Rules Count",
            "Benign Baseline (NORMAL_OPERATION)": base_rules,
            f"Selected ({result['scenario_id']})": sel_rules,
            "Delta": sel_rules - base_rules,
        },
        {
            "Metric": "Risk Score / Level",
            "Benign Baseline (NORMAL_OPERATION)": _risk_display(baseline),
            f"Selected ({result['scenario_id']})": _risk_display(result),
            "Delta": f"{sel_score - base_score:+.1f}",
        },
        {
            "Metric": "Reachable / Blast-Radius Nodes",
            "Benign Baseline (NORMAL_OPERATION)": base_blast,
            f"Selected ({result['scenario_id']})": sel_blast,
            "Delta": sel_blast - base_blast,
        },
    ]
    st.dataframe(comparison_rows, use_container_width=True, hide_index=True)

evidence = result.get("key_evidence", [])
if evidence:
    st.subheader("Key Evidence")
    st.dataframe(evidence, use_container_width=True, hide_index=True)

if result.get("truncation_notes"):
    st.caption("Truncation notes: " + " | ".join(result["truncation_notes"]))
