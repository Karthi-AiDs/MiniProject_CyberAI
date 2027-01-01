from __future__ import annotations

from typing import Any

import streamlit as st

from api_client import render_sidebar_connection

st.set_page_config(
    page_title="CyberSentinel — Containment Results",
    layout="wide",
)

render_sidebar_connection()
st.title("Selective Containment Recommendations")

result: dict[str, Any] | None = st.session_state.get("selected_result")
if result is None:
    st.info("No simulation run found in session. Run a scenario on the **Attack Simulation** page first.")
    st.stop()

st.warning(
    "ADVISORY ONLY: Containment recommendations strictly enforce `requires_approval=True` and "
    "`is_executed=False`. No live agent, graph, or infrastructure mutations are performed."
)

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

st.subheader("Preserved Healthy Components")
if preserved:
    st.write(", ".join(f"`{node}`" for node in preserved))
else:
    st.write("None reported.")
