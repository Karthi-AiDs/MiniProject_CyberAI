from __future__ import annotations

import os
from typing import Any

import requests
import streamlit as st

DEFAULT_API_URL = os.getenv("CYBERSENTINEL_API_URL", "http://127.0.0.1:8000").rstrip("/")


def _default_api_key() -> str:
    demo_key = os.getenv("CYBERSENTINEL_DEMO_API_KEY", "").strip()
    if demo_key:
        return demo_key
    raw_ops = os.getenv("CYBERSENTINEL_OPERATOR_API_KEYS", "")
    for part in raw_ops.split(","):
        if part.strip():
            return part.strip()
    return ""


def render_sidebar_connection() -> tuple[str, str]:
    st.sidebar.header("Connection")
    api_url = st.sidebar.text_input(
        "Backend API URL",
        value=st.session_state.get("api_url", DEFAULT_API_URL),
    ).rstrip("/")
    api_key = st.sidebar.text_input(
        "Operator API Key",
        value=st.session_state.get("api_key", _default_api_key()),
        type="password",
    )
    st.session_state["api_url"] = api_url
    st.session_state["api_key"] = api_key
    st.sidebar.caption("Synthetic demo only (`persisted_to_db=False`).")
    return api_url, api_key


def _headers(api_key: str) -> dict[str, str]:
    return {"X-API-Key": api_key} if api_key else {}


def fetch_scenarios(api_url: str, api_key: str) -> list[dict[str, Any]]:
    resp = requests.get(
        f"{api_url}/api/v1/demo/scenarios",
        headers=_headers(api_key),
        timeout=15,
    )
    resp.raise_for_status()
    return list(resp.json().get("scenarios", []))


def run_scenario(api_url: str, api_key: str, scenario_id: str) -> dict[str, Any]:
    resp = requests.post(
        f"{api_url}/api/v1/demo/scenarios/{scenario_id}/run",
        headers=_headers(api_key),
        timeout=30,
    )
    resp.raise_for_status()
    return dict(resp.json())


def submit_containment_decision(
    api_url: str,
    api_key: str,
    *,
    scenario_id: str,
    plan_id: str | None,
    action_summary: str,
    decision: str,
    note: str = "",
) -> dict[str, Any]:
    resp = requests.post(
        f"{api_url}/api/v1/demo/containment/decision",
        headers=_headers(api_key),
        json={
            "scenario_id": scenario_id,
            "plan_id": plan_id,
            "action_summary": action_summary,
            "decision": decision,
            "note": note,
        },
        timeout=15,
    )
    resp.raise_for_status()
    return dict(resp.json())


def fetch_containment_decisions(
    api_url: str,
    api_key: str,
    scenario_id: str | None = None,
) -> list[dict[str, Any]]:
    params = {"scenario_id": scenario_id} if scenario_id else None
    resp = requests.get(
        f"{api_url}/api/v1/demo/containment/decisions",
        headers=_headers(api_key),
        params=params,
        timeout=15,
    )
    resp.raise_for_status()
    return list(resp.json().get("decisions", []))
