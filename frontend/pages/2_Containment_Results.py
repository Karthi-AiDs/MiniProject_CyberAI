from __future__ import annotations

from typing import Any

import requests
import streamlit as st

from api_client import (
    fetch_containment_decisions,
    render_sidebar_connection,
    submit_containment_decision,
)

st.set_page_config(
    page_title="CyberSentinel — Containment Results",
    layout="wide",
)

api_url, api_key = render_sidebar_connection()
st.title("Selective Containment Recommendations")

st.warning(
    "ADVISORY ONLY: Operator approval/rejection is recorded in the backend audit log, and "
    "`requires_approval=True` / `is_executed=False` remain strictly enforced. "
    "No live agent, graph, or infrastructure mutations are executed."
)

result: dict[str, Any] | None = st.session_state.get("selected_result")

if result is None:
    st.info("No simulation run found in session. Run a scenario on the **Attack Simulation** page to review or approve a plan.")
else:
    st.caption(f"Scenario: **{result['scenario_id']}** — {result['title']}")

    containment: dict[str, Any] | None = result.get("containment")
    preserved: list[str] = result.get("preserved_healthy_nodes", [])

    if containment is None:
        st.success("No containment action required for this scenario.")
    else:
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Primary Action", containment.get("primary_action") or "None")
        c2.metric("Status", containment.get("status", "PROPOSED"))
        c3.metric("Projected Risk Reduction", f"{float(containment.get('projected_risk_reduction', 0.0)):.1f}")
        c4.metric(
            "Exposure Reduction",
            f"{float(containment.get('projected_exposure_reduction_pct', 0.0)):.1f}%",
        )

        st.write(
            f"**Plan ID:** `{containment.get('plan_id')}` | "
            f"**Source:** `{containment.get('source_id')}` | "
            f"**requires_approval:** `{containment.get('requires_approval')}` | "
            f"**is_executed:** `{containment.get('is_executed')}`"
        )
        if containment.get("summary"):
            st.info(containment["summary"])

        recommendations = containment.get("recommendations", [])
        if recommendations:
            st.subheader("Recommended Containment Actions")
            st.dataframe(recommendations, use_container_width=True, hide_index=True)

        if containment.get("preserved_healthy_nodes"):
            preserved = containment["preserved_healthy_nodes"]

        st.divider()
        st.subheader("Operator Approval Decision")
        note = st.text_input("Decision Note (optional)", key="containment_decision_note")
        action_summary = (
            f"{containment.get('primary_action') or 'CONTAINMENT'}: "
            f"{containment.get('summary') or containment.get('source_id') or result['scenario_id']}"
        )[:500]

        btn_approve, btn_reject = st.columns(2)
        with btn_approve:
            approve_clicked = st.button("Approve Plan", type="primary", use_container_width=True)
        with btn_reject:
            reject_clicked = st.button("Reject Plan", use_container_width=True)

        if approve_clicked or reject_clicked:
            if not api_key:
                st.error("Operator API key is required to record a containment decision.")
            else:
                decision_val = "APPROVED" if approve_clicked else "REJECTED"
                try:
                    saved = submit_containment_decision(
                        api_url,
                        api_key,
                        scenario_id=result["scenario_id"],
                        plan_id=containment.get("plan_id"),
                        action_summary=action_summary,
                        decision=decision_val,
                        note=note,
                    )
                    st.success(
                        f"Recorded {saved['approval_status']} ({saved['decision_id']}) in SQLite audit log; "
                        f"is_executed={saved['is_executed']}."
                    )
                except requests.RequestException as exc:
                    st.error(f"Failed to record decision: {exc}")

    st.subheader("Preserved Healthy Components")
    if preserved:
        st.write(", ".join(f"`{node}`" for node in preserved))
    else:
        st.write("None reported.")

st.divider()
st.subheader("Persisted Decision History (SQLite)")
if not api_key:
    st.info("Enter an Operator API key in the sidebar to view persisted containment decisions.")
else:
    try:
        decisions = fetch_containment_decisions(api_url, api_key)
        if decisions:
            history_rows = [
                {
                    "Status": d["approval_status"],
                    "Scenario": d["scenario_id"],
                    "Plan ID": d.get("plan_id") or "",
                    "Action Summary": d["action_summary"],
                    "Decided By": d["decided_by"],
                    "Decided At (UTC)": d["decided_at"],
                    "Note": d.get("note", ""),
                    "Requires Approval": d["requires_approval"],
                    "Executed": d["is_executed"],
                }
                for d in decisions
            ]
            st.dataframe(history_rows, use_container_width=True, hide_index=True)
        else:
            st.info("No containment approval decisions recorded yet.")
    except requests.RequestException as exc:
        st.error(f"Failed to load persisted decisions: {exc}")
