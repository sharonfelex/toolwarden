"""ToolWarden executive security operations dashboard."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st


st.set_page_config(page_title="ToolWarden | AI Tool Security", page_icon="🛡️", layout="wide")

st.markdown(
    """
    <style>
    [data-testid="stAppViewContainer"] {background:#080b12;}
    [data-testid="stSidebar"] {background:#0d1322;}
    [data-testid="stHeader"] {background:rgba(8,11,18,0);}
    h1,h2,h3,[data-testid="stMetricLabel"] {color:#edf3ff;}
    .hero {padding:1.25rem 1.5rem;border:1px solid #26324a;border-radius:16px;
           background:linear-gradient(120deg,#12182b,#09101d);}
    .live {color:#64dea0;font-weight:800;font-size:.78rem;}
    </style>
    """,
    unsafe_allow_html=True,
)

STATE_DIR = Path(__file__).resolve().parent / "demo_state"
HOME_STATE = Path.home() / ".toolwarden"


def load_events() -> list[dict]:
    candidates = [HOME_STATE / "events.jsonl", STATE_DIR / "events.jsonl"]
    for path in candidates:
        if path.exists():
            rows = []
            for line in path.read_text(encoding="utf-8").splitlines():
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
            if rows:
                return rows
    return [
        {"event": "call", "tool": "web__fetch", "decision": "allowed", "risk": "medium", "timestamp": "2026-12-24T08:00:00Z"},
        {"event": "call", "tool": "files__read", "decision": "blocked", "risk": "high", "timestamp": "2026-12-24T08:05:00Z"},
        {"event": "call", "tool": "email__send", "decision": "held", "risk": "high", "timestamp": "2026-12-24T08:10:00Z"},
    ]


events = load_events()
uploaded = st.sidebar.file_uploader("Upload ToolWarden JSONL events", type=["jsonl", "json"])
if uploaded:
    rows = []
    for line in uploaded.getvalue().decode("utf-8", errors="replace").splitlines():
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    if rows:
        events = rows
        st.sidebar.success(f"Loaded {len(rows):,} uploaded events")
calls = [e for e in events if e.get("event") == "call" or "tool" in e]
decisions = pd.Series([str(e.get("decision", "unknown")).lower() for e in calls])

st.markdown('<div class="hero"><div class="live">● CONTROL PLANE ACTIVE</div>'
            '<h1>ToolWarden — AI Tool Security Operations</h1>'
            '<p>Policy enforcement, provenance controls, approval workflows and MCP tool observability.</p></div>',
            unsafe_allow_html=True)

st.sidebar.title("ToolWarden")
st.sidebar.caption("State source: " + ("local runtime" if (HOME_STATE / "events.jsonl").exists() else "demo/fallback"))
mode = st.sidebar.selectbox("View", ["Executive", "Tool activity", "Policy & provenance", "Threat flows"])

c1, c2, c3, c4 = st.columns(4)
c1.metric("Observed calls", len(calls))
c2.metric("Blocked", int(decisions.eq("blocked").sum()))
c3.metric("Held", int(decisions.eq("held").sum()))
c4.metric("Allowed", int(decisions.eq("allowed").sum()))

if mode == "Executive":
    left, right = st.columns([1.4, 1])
    with left:
        st.subheader("Decision posture")
        counts = decisions.value_counts().rename_axis("Decision").reset_index(name="Count")
        st.plotly_chart(px.bar(counts, x="Decision", y="Count", color="Decision"), use_container_width=True)
    with right:
        st.subheader("Risk posture")
        risks = pd.Series([str(e.get("risk", "unknown")) for e in calls]).value_counts().rename_axis("Risk").reset_index(name="Count")
        st.plotly_chart(px.pie(risks, names="Risk", values="Count"), use_container_width=True)
    st.subheader("Executive summary")
    st.write(
        "ToolWarden provides an enforceable control plane between AI agents and MCP tools. "
        "The 24-hour priority is to review held outbound actions, verify provenance boundaries, "
        "and convert frequently observed shadow-mode paths into least-privilege policy."
    )

elif mode == "Tool activity":
    st.subheader("Tool call activity")
    if calls:
        st.dataframe(pd.DataFrame(calls).tail(500), use_container_width=True)
    else:
        st.info("No tool-call events found.")

elif mode == "Policy & provenance":
    st.subheader("Policy controls")
    st.write("- Shadow/enforce modes")
    st.write("- Tool pinning and rug-pull detection")
    st.write("- Private-to-outbound provenance enforcement")
    st.write("- Chain and injection escalation")
    st.write("- Explicit approval/deny workflow")
    policy_path = Path(__file__).resolve().parent / "policy.real.yaml"
    if policy_path.exists():
        with st.expander("Current policy"):
            st.code(policy_path.read_text(encoding="utf-8"))

else:
    st.subheader("Toxic-flow view")
    st.info("No live toxic-flow dataset is available. Connect runtime events to ~/.toolwarden/events.jsonl for live flow analysis.")

st.divider()
st.caption(f"Dashboard rendered {datetime.utcnow().isoformat(timespec='seconds')}Z · demo/fallback data is explicitly labeled")
