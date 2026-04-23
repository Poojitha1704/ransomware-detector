"""
Streamlit dashboard for the Ransomware Detection System.

Run with:
    streamlit run dashboard.py
"""
from __future__ import annotations
import time
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from config import EVENTS_LOG, ALERTS_LOG
from utils import read_state

st.set_page_config(page_title="Ransomware Detection Dashboard",
                   page_icon="🛡️", layout="wide")

# ---------- Styles for the live alert panel ----------
st.markdown("""
<style>
.alert-panel {
    max-height: 360px;
    overflow-y: auto;
    border: 1px solid rgba(255,255,255,0.08);
    border-radius: 8px;
    padding: 8px;
    background: rgba(0,0,0,0.15);
}
.alert-row {
    padding: 8px 10px;
    margin-bottom: 6px;
    border-radius: 6px;
    border-left: 4px solid #888;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 0.85rem;
    line-height: 1.35;
}
.alert-row.CRITICAL { background: rgba(220, 38, 38, 0.18); border-left-color: #ef4444; }
.alert-row.WARNING  { background: rgba(234, 179, 8, 0.15);  border-left-color: #eab308; }
.alert-row.INFO     { background: rgba(59, 130, 246, 0.12); border-left-color: #3b82f6; }
.alert-meta { opacity: 0.75; font-size: 0.75rem; margin-top: 2px; }
.alert-badge {
    display: inline-block; padding: 1px 6px; border-radius: 4px;
    font-weight: 700; font-size: 0.7rem; margin-right: 6px;
}
.alert-badge.CRITICAL { background: #ef4444; color: white; }
.alert-badge.WARNING  { background: #eab308; color: black; }
.alert-badge.INFO     { background: #3b82f6; color: white; }
@keyframes pulse {
    0% { box-shadow: 0 0 0 0 rgba(239,68,68,0.6); }
    70%{ box-shadow: 0 0 0 10px rgba(239,68,68,0); }
    100%{ box-shadow: 0 0 0 0 rgba(239,68,68,0); }
}
.alert-row.CRITICAL.new { animation: pulse 1.4s ease-out 2; }
</style>
""", unsafe_allow_html=True)

st.title("🛡️ Ransomware Detection Dashboard")
st.caption("Behavior-based monitoring — file events, entropy, process activity, and alerts.")

# ---------- Sidebar ----------
st.sidebar.header("Controls")
auto_refresh = st.sidebar.checkbox("Auto-refresh (3s)", value=True)
window_min = st.sidebar.slider("Time window (minutes)", 1, 120, 15)

st.sidebar.markdown("### 🚨 Live alert filters")
sev_filter = st.sidebar.multiselect(
    "Severities to show",
    options=["CRITICAL", "WARNING", "INFO"],
    default=["CRITICAL", "WARNING"],
)
indicator_filter = st.sidebar.text_input("Indicator contains", value="")
auto_scroll = st.sidebar.checkbox("Auto-scroll to newest CRITICAL", value=True)
sound_on_critical = st.sidebar.checkbox("🔔 Beep on new CRITICAL", value=False)
max_panel_rows = st.sidebar.slider("Max rows in live panel", 10, 200, 50)

state = read_state()
status = "🟢 RUNNING" if state.get("running") else "🔴 STOPPED"
st.sidebar.markdown(f"**Monitor status:** {status}")
if state.get("target"):
    st.sidebar.markdown(f"**Watching:** `{state['target']}`")
if state.get("event_count") is not None:
    st.sidebar.markdown(f"**Events seen:** {state.get('event_count', 0)}")


def load_csv(path: Path) -> pd.DataFrame:
    if not path.exists():
        return pd.DataFrame()
    try:
        df = pd.read_csv(path)
    except pd.errors.EmptyDataError:
        return pd.DataFrame()
    if "timestamp" in df.columns:
        df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    return df


events = load_csv(EVENTS_LOG)
alerts_all = load_csv(ALERTS_LOG)

if not events.empty:
    cutoff = pd.Timestamp.now() - pd.Timedelta(minutes=window_min)
    events = events[events["timestamp"] >= cutoff]
if not alerts_all.empty:
    cutoff = pd.Timestamp.now() - pd.Timedelta(minutes=window_min)
    alerts_all = alerts_all[alerts_all["timestamp"] >= cutoff]

# ---------- Track new CRITICALs across reruns ----------
if "last_critical_count" not in st.session_state:
    st.session_state.last_critical_count = 0
if "last_alert_ts" not in st.session_state:
    st.session_state.last_alert_ts = None

current_critical_count = 0 if alerts_all.empty else int((alerts_all["severity"] == "CRITICAL").sum())
new_critical = current_critical_count > st.session_state.last_critical_count
st.session_state.last_critical_count = current_critical_count

# ---------- KPIs ----------
c1, c2, c3, c4 = st.columns(4)
c1.metric("Total events", len(events))
c2.metric("Modifications",
          int((events["event_type"] == "modified").sum()) if not events.empty else 0)
c3.metric("Renames",
          int((events["event_type"] == "renamed").sum()) if not events.empty else 0)
c4.metric("Alerts", len(alerts_all),
          delta=current_critical_count if current_critical_count else None,
          delta_color="inverse")

# ---------- 🚨 LIVE ALERT PANEL ----------
st.divider()
header_col, status_col = st.columns([3, 1])
with header_col:
    st.subheader("🚨 Live alert feed")
with status_col:
    if new_critical:
        st.error(f"⚠️ {current_critical_count - (st.session_state.last_critical_count - (current_critical_count - st.session_state.last_critical_count))} new CRITICAL!")
    else:
        st.caption(f"{current_critical_count} CRITICAL · {len(alerts_all)} total in window")

# Apply filters for the live panel
panel = alerts_all.copy()
if not panel.empty:
    if sev_filter:
        panel = panel[panel["severity"].isin(sev_filter)]
    if indicator_filter.strip():
        panel = panel[panel["indicator"].astype(str)
                      .str.contains(indicator_filter.strip(), case=False, na=False)]
    panel = panel.sort_values("timestamp", ascending=False).head(max_panel_rows)

if panel.empty:
    st.info("No alerts match the current filters.")
else:
    # Build HTML feed (newest first). Mark the first CRITICAL as `.new` so it pulses.
    rows_html = []
    flagged_new = False
    for _, a in panel.iterrows():
        sev = str(a.get("severity", "INFO")).upper()
        is_new = (not flagged_new) and sev == "CRITICAL" and new_critical
        if is_new:
            flagged_new = True
        ts = a.get("timestamp")
        ts_str = ts.strftime("%H:%M:%S") if pd.notna(ts) else ""
        details = str(a.get("details", "")).replace("<", "&lt;").replace(">", "&gt;")
        proc = str(a.get("process", "unknown"))
        pid = a.get("pid", "")
        ind = str(a.get("indicator", ""))
        new_cls = " new" if is_new else ""
        anchor = ' id="newest-critical"' if is_new and auto_scroll else ""
        rows_html.append(f"""
        <div class="alert-row {sev}{new_cls}"{anchor}>
            <span class="alert-badge {sev}">{sev}</span>
            <strong>{ind}</strong> — {details}
            <div class="alert-meta">🕒 {ts_str} · 🧩 {proc} (pid {pid})</div>
        </div>
        """)
    panel_html = f'<div class="alert-panel" id="alert-panel">{"".join(rows_html)}</div>'
    st.markdown(panel_html, unsafe_allow_html=True)

    # Auto-scroll: jump the panel to the newest CRITICAL row.
    if auto_scroll and new_critical and flagged_new:
        st.markdown("""
        <script>
            const el = window.parent.document.getElementById('newest-critical');
            if (el) { el.scrollIntoView({behavior: 'smooth', block: 'center'}); }
        </script>
        """, unsafe_allow_html=True)

    if sound_on_critical and new_critical:
        # Tiny inline beep (base64 WAV) — only plays when a new CRITICAL appears.
        st.markdown("""
        <audio autoplay>
          <source src="data:audio/wav;base64,UklGRiQAAABXQVZFZm10IBAAAAABAAEARKwAAIhYAQACABAAZGF0YQAAAAA=" type="audio/wav">
        </audio>
        """, unsafe_allow_html=True)

st.divider()

# ---------- Activity over time ----------
left, right = st.columns([2, 1])
with left:
    st.subheader("File activity over time")
    if events.empty:
        st.info("No events yet. Start the monitor and trigger some file activity.")
    else:
        per_min = (events
                   .assign(minute=events["timestamp"].dt.floor("min"))
                   .groupby(["minute", "event_type"])
                   .size().reset_index(name="count"))
        fig = px.bar(per_min, x="minute", y="count", color="event_type", barmode="stack")
        fig.update_layout(height=350, margin=dict(l=10, r=10, t=10, b=10))
        st.plotly_chart(fig, use_container_width=True)

with right:
    st.subheader("Top processes")
    if events.empty or "process" not in events.columns:
        st.info("No process data yet.")
    else:
        top = (events["process"].fillna("unknown")
               .value_counts().head(10).reset_index())
        top.columns = ["process", "events"]
        st.dataframe(top, use_container_width=True, hide_index=True)

st.divider()

# ---------- Entropy ----------
st.subheader("File entropy (modifications)")
if events.empty or "entropy" not in events.columns:
    st.info("No entropy data yet.")
else:
    ent = events[events["event_type"] == "modified"].copy()
    ent["entropy"] = pd.to_numeric(ent["entropy"], errors="coerce")
    ent = ent.dropna(subset=["entropy"])
    if ent.empty:
        st.info("No entropy samples yet.")
    else:
        fig = px.scatter(ent, x="timestamp", y="entropy", color="process",
                         hover_data=["path"])
        fig.add_hline(y=7.5, line_dash="dash", line_color="red",
                      annotation_text="Suspicious threshold (7.5)")
        fig.update_layout(height=300, margin=dict(l=10, r=10, t=10, b=10))
        st.plotly_chart(fig, use_container_width=True)

st.divider()

# ---------- Full alerts table + export ----------
with st.expander("Full alerts table (within window)", expanded=False):
    if alerts_all.empty:
        st.success("No alerts in the selected window.")
    else:
        st.dataframe(
            alerts_all.sort_values("timestamp", ascending=False),
            use_container_width=True, hide_index=True,
        )
        st.download_button("Export alerts CSV",
                           alerts_all.to_csv(index=False).encode("utf-8"),
                           file_name="alerts.csv", mime="text/csv")

with st.expander("Raw event log", expanded=False):
    if events.empty:
        st.write("No events.")
    else:
        st.dataframe(events.sort_values("timestamp", ascending=False).head(500),
                     use_container_width=True, hide_index=True)
        st.download_button("Export events CSV",
                           events.to_csv(index=False).encode("utf-8"),
                           file_name="events.csv", mime="text/csv")

if auto_refresh:
    time.sleep(3)
    st.rerun()
