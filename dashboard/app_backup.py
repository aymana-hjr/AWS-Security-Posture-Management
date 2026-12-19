import streamlit as st
import json
from pathlib import Path
import pandas as pd
import plotly.express as px


st.set_page_config(
    page_title="AWS Security Posture Management",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ AWS Security Posture Management")

st.caption("Cloud Security Audit & Compliance Dashboard")

REPORT_PATH = (
    Path(__file__).resolve().parent.parent
    / "reports"
    / "scan_before.json"
)

if not REPORT_PATH.exists():
    st.error("Security report not found.")
    st.stop()

with open(REPORT_PATH, "r", encoding="utf-8") as file:
    report = json.load(file)

summary = report["summary"]

st.success("Security report loaded successfully")

st.write("Environment:", report["environment"])
st.write("Scan date:", report["scan_date"])

st.divider()

st.subheader("Security Overview")

col1, col2, col3, col4, col5 = st.columns(5)

col1.metric("Security Score", f"{summary['score']}%")
col2.metric("Evaluations", summary["total"])
col3.metric("Passed", summary["passed"])
col4.metric("Failed", summary["failed"])
col5.metric("Errors", summary["errors"])

st.divider()

st.subheader("Risk Overview")

col1, col2 = st.columns(2)

col1.metric("🔴 Critical Findings", summary["critical"])
col2.metric("🟠 High Findings", summary["high"])

st.progress(summary["score"] / 100)

st.divider()

st.subheader("Security Analytics")

df = pd.DataFrame(report["findings"])

col1, col2 = st.columns(2)

# Compliance chart
with col1:

    status_counts = df["status"].value_counts().reset_index()
    status_counts.columns = ["Status", "Count"]

    fig_status = px.pie(
        status_counts,
        names="Status",
        values="Count",
        title="Compliance Status",
        hole=0.55,
        color="Status",
        color_discrete_map={
            "PASS": "#22c55e",
            "FAIL": "#ef4444",
            "ERROR": "#f59e0b"
        }
    )

    st.plotly_chart(fig_status, use_container_width=True)


# Severity chart
with col2:

    failed_df = df[df["status"] == "FAIL"]

    severity_counts = (
        failed_df["severity"].value_counts().reset_index()
    )

    severity_counts.columns = ["Severity", "Count"]

    fig_severity = px.bar(
        severity_counts,
        x="Severity",
        y="Count",
        color="Severity",
        title="Findings by Severity",
        text_auto=True,
        color_discrete_map={
            "CRITICAL": "#dc2626",
            "HIGH": "#f97316",
            "MEDIUM": "#eab308",
            "LOW": "#22c55e"
        }
    )

    st.plotly_chart(fig_severity, use_container_width=True)


st.subheader("Security Status by AWS Service")

service_counts = (
    df.groupby(["service", "status"])
    .size()
    .reset_index(name="Count")
)

fig_services = px.bar(
    service_counts,
    x="service",
    y="Count",
    color="status",
    barmode="group",
    text_auto=True,
    labels={
        "service": "AWS Service",
        "status": "Status"
    },
    color_discrete_map={
        "PASS": "#22c55e",
        "FAIL": "#ef4444",
        "ERROR": "#f59e0b"
    }
)

st.plotly_chart(fig_services, use_container_width=True)

st.divider()

st.subheader("Security Findings")

col1, col2, col3 = st.columns(3)

with col1:
    selected_services = st.multiselect(
        "AWS Service",
        options=sorted(df["service"].unique()),
        default=sorted(df["service"].unique())
    )

with col2:
    selected_severities = st.multiselect(
        "Severity",
        options=sorted(df["severity"].unique()),
        default=sorted(df["severity"].unique())
    )

with col3:
    selected_status = st.multiselect(
        "Status",
        options=sorted(df["status"].unique()),
        default=["FAIL"]
    )



filtered_df = df[
    (df["service"].isin(selected_services)) &
    (df["severity"].isin(selected_severities)) &
    (df["status"].isin(selected_status))
]

st.write(f"Matching evaluations: {len(filtered_df)}")

st.dataframe(
    filtered_df,
    use_container_width=True,
    hide_index=True
)


st.divider()

st.subheader("Export Security Reports")

col1, col2 = st.columns(2)

with col1:
    st.download_button(
        label="Download JSON Report",
        data=json.dumps(report, indent=4),
        file_name="security_report.json",
        mime="application/json"
    )

with col2:
    st.download_button(
        label="Download CSV Report",
        data=df.to_csv(index=False),
        file_name="security_report.csv",
        mime="text/csv"
    )