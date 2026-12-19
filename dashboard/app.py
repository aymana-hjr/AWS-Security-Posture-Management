import streamlit as st
import json
from pathlib import Path
import pandas as pd
import plotly.express as px


# ==================================================
# PAGE CONFIGURATION
# ==================================================

st.set_page_config(
    page_title="AWS Security Posture Management",
    page_icon="🛡️",
    layout="wide"
)

st.title("AWS Security Posture Management")
st.caption("Cloud Security Audit & Auto-Remediation Dashboard")


# ==================================================
# REPORT LOADING
# ==================================================

REPORTS_DIR = (
    Path(__file__).resolve().parent.parent / "reports"
)


def load_report(filename):

    filepath = REPORTS_DIR / filename

    if not filepath.exists():
        st.error(f"Report not found: {filename}")
        st.stop()

    try:
        with open(filepath, "r", encoding="utf-8") as file:
            return json.load(file)

    except (OSError, json.JSONDecodeError) as error:
        st.error(f"Unable to load {filename}: {error}")
        st.stop()


before = load_report("scan_before.json")
after = load_report("scan_after.json")
latest = load_report("scan_latest.json")

before_summary = before["summary"]
after_summary = after["summary"]

df_before = pd.DataFrame(before["findings"])
df_after = pd.DataFrame(after["findings"])
df_latest = pd.DataFrame(latest["findings"])


STATUS_COLORS = {
    "PASS": "#22c55e",
    "FAIL": "#ef4444",
    "ERROR": "#f59e0b"
}

PERIOD_COLORS = {
    "Before": "#ef4444",
    "After": "#22c55e"
}


# ==================================================
# SIDEBAR
# ==================================================

st.sidebar.header("CSPM Platform")

st.sidebar.write("Environment: LocalStack")

page = st.sidebar.radio(
    "Navigation",
    [
        "Security Overview",
        "Security Findings",
        "Remediation Analysis",
        "Reports & Exports"
    ]
)

st.sidebar.divider()

st.sidebar.caption("Monitored AWS Services")
st.sidebar.write("Amazon S3")
st.sidebar.write("AWS IAM")
st.sidebar.write("Amazon EC2")

st.sidebar.divider()
st.sidebar.caption("AWS Security Lab | CSPM Project")


# ==================================================
# PAGE 1 - SECURITY OVERVIEW
# ==================================================

if page == "Security Overview":

    st.header("Security Overview")

    summary = latest["summary"]

    st.write("Environment:", latest["environment"])
    st.write("Last scan:", latest["scan_date"])

    score = summary["score"]

    col1, col2, col3, col4, col5 = st.columns(5)

    col1.metric(
        "Security Score",
        f"{score:.2f}%" if score is not None else "N/A"
    )

    col2.metric("Evaluations", summary["total"])
    col3.metric("Passed", summary["passed"])
    col4.metric("Failed", summary["failed"])
    col5.metric("Errors", summary["errors"])

    if score is not None:
        st.progress(score / 100)

    if summary["errors"] > 0:
        st.warning("The security scan is incomplete.")

    elif summary["failed"] == 0 and summary["total"] > 0:
        st.success("All evaluated security controls are compliant.")

    else:
        st.warning("Review the security evaluation results.")

    st.divider()

    st.subheader("Risk Overview")

    col1, col2 = st.columns(2)

    col1.metric("Critical Findings", summary["critical"])
    col2.metric("High Findings", summary["high"])

    st.divider()

    col1, col2 = st.columns(2)

    with col1:

        status_counts = (
            df_latest["status"]
            .value_counts()
            .reindex(["PASS", "FAIL", "ERROR"], fill_value=0)
            .rename_axis("Status")
            .reset_index(name="Count")
        )

        fig = px.pie(
            status_counts,
            names="Status",
            values="Count",
            hole=0.55,
            title="Compliance Status",
            color="Status",
            color_discrete_map=STATUS_COLORS
        )

        st.plotly_chart(fig, use_container_width=True)

    with col2:

        severity_counts = (
            df_latest[df_latest["status"] == "FAIL"]["severity"]
            .value_counts()
            .reindex(
                ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                fill_value=0
            )
            .rename_axis("Severity")
            .reset_index(name="Count")
        )

        fig = px.bar(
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

        st.plotly_chart(fig, use_container_width=True)

    st.subheader("Security Status by AWS Service")

    service_counts = (
        df_latest.groupby(["service", "status"])
        .size()
        .reset_index(name="Count")
    )

    fig = px.bar(
        service_counts,
        x="service",
        y="Count",
        color="status",
        barmode="group",
        text_auto=True,
        color_discrete_map=STATUS_COLORS
    )

    st.plotly_chart(fig, use_container_width=True)


# ==================================================
# PAGE 2 - SECURITY FINDINGS
# ==================================================

elif page == "Security Findings":

    st.header("Security Findings")

    selected_report = st.selectbox(
        "Select security report",
        [
            "Before Remediation",
            "After Remediation",
            "Latest Scan"
        ]
    )

    reports = {
        "Before Remediation": df_before,
        "After Remediation": df_after,
        "Latest Scan": df_latest
    }

    df = reports[selected_report].copy()

    col1, col2, col3 = st.columns(3)

    with col1:

        services = sorted(df["service"].unique())

        selected_services = st.multiselect(
            "AWS Service",
            options=services,
            default=services
        )

    with col2:

        severities = sorted(df["severity"].unique())

        selected_severities = st.multiselect(
            "Severity",
            options=severities,
            default=severities
        )

    with col3:

        statuses = sorted(df["status"].unique())

        selected_statuses = st.multiselect(
            "Status",
            options=statuses,
            default=["FAIL"] if "FAIL" in statuses else statuses
        )

    filtered_df = df[
        df["service"].isin(selected_services)
        & df["severity"].isin(selected_severities)
        & df["status"].isin(selected_statuses)
    ]

    st.metric("Matching Evaluations", len(filtered_df))

    st.dataframe(
        filtered_df,
        use_container_width=True,
        hide_index=True
    )


# ==================================================
# PAGE 3 - REMEDIATION ANALYSIS
# ==================================================

elif page == "Remediation Analysis":

    st.header("Remediation Analysis")

    st.caption("Comparison of security posture before and after remediation")

    # Identify resources using stable identifiers

    def finding_key(finding):

        return (
            finding["check_id"],
            finding["service"],
            finding.get("resource_id") or finding["resource"]
        )

    after_index = {
        finding_key(finding): finding
        for finding in after["findings"]
    }

    corrected = []

    for finding in before["findings"]:

        if finding["status"] != "FAIL":
            continue

        matching = after_index.get(finding_key(finding))

        if matching and matching["status"] == "PASS":

            corrected.append({
                "Check ID": finding["check_id"],
                "Service": finding["service"],
                "Resource": finding["resource"],
                "Finding": finding["title"],
                "Severity": finding["severity"],
                "Before": "FAIL",
                "After": "PASS"
            })

    corrected_count = len(corrected)

    score_before = before_summary["score"]
    score_after = after_summary["score"]

    improvement = (
        score_after - score_before
        if score_before is not None and score_after is not None
        else None
    )

    success_rate = (
        corrected_count / before_summary["failed"] * 100
        if before_summary["failed"] > 0
        else None
    )

    # KPI cards

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Score Before",
        f"{score_before:.2f}%"
        if score_before is not None else "N/A"
    )

    col2.metric(
        "Score After",
        f"{score_after:.2f}%"
        if score_after is not None else "N/A",
        delta=(
            f"{improvement:+.2f} points"
            if improvement is not None else None
        )
    )

    col3.metric(
        "Security Improvement",
        f"{improvement:+.2f} points"
        if improvement is not None else "N/A"
    )

    col1, col2, col3 = st.columns(3)

    col1.metric("Remediated Findings", corrected_count)

    col2.metric(
        "Remediation Success Rate",
        f"{success_rate:.2f}%"
        if success_rate is not None else "N/A"
    )

    col3.metric(
        "Remaining Findings",
        after_summary["failed"]
    )

    if before_summary["errors"] or after_summary["errors"]:
        st.warning("Comparison includes incomplete scans.")

    st.divider()

    # Security score comparison

    score_df = pd.DataFrame({
        "Phase": ["Before", "After"],
        "Score": [score_before, score_after]
    })

    fig = px.bar(
        score_df,
        x="Phase",
        y="Score",
        color="Phase",
        text_auto=True,
        title="Security Score Improvement",
        color_discrete_map=PERIOD_COLORS,
        range_y=[0, 110]
    )

    st.plotly_chart(fig, use_container_width=True)

    # Severity comparison

    severity_df = pd.DataFrame({
        "Severity": ["CRITICAL", "HIGH"],
        "Before": [
            before_summary["critical"],
            before_summary["high"]
        ],
        "After": [
            after_summary["critical"],
            after_summary["high"]
        ]
    })

    col1, col2 = st.columns(2)

    with col1:

        fig = px.bar(
            severity_df,
            x="Severity",
            y=["Before", "After"],
            barmode="group",
            text_auto=True,
            title="Findings by Severity",
            color_discrete_map=PERIOD_COLORS
        )

        st.plotly_chart(fig, use_container_width=True)

    # Compliance comparison

    with col2:

        compliance_df = pd.DataFrame({
            "Status": ["PASS", "FAIL", "ERROR"],
            "Before": [
                before_summary["passed"],
                before_summary["failed"],
                before_summary["errors"]
            ],
            "After": [
                after_summary["passed"],
                after_summary["failed"],
                after_summary["errors"]
            ]
        })

        fig = px.bar(
            compliance_df,
            x="Status",
            y=["Before", "After"],
            barmode="group",
            text_auto=True,
            title="Compliance Comparison",
            color_discrete_map=PERIOD_COLORS
        )

        st.plotly_chart(fig, use_container_width=True)

    # Comparison by AWS service

    services = sorted(
        set(df_before["service"])
        | set(df_after["service"])
    )

    service_df = pd.DataFrame({
        "Service": services,

        "Before": (
            df_before[df_before["status"] == "FAIL"]
            .groupby("service")
            .size()
            .reindex(services, fill_value=0)
            .values
        ),

        "After": (
            df_after[df_after["status"] == "FAIL"]
            .groupby("service")
            .size()
            .reindex(services, fill_value=0)
            .values
        )
    })

    fig = px.bar(
        service_df,
        x="Service",
        y=["Before", "After"],
        barmode="group",
        text_auto=True,
        title="Security Findings by AWS Service",
        color_discrete_map=PERIOD_COLORS
    )

    st.plotly_chart(fig, use_container_width=True)

    st.divider()

    st.subheader("Successfully Remediated Findings")

    if corrected:

        st.dataframe(
            pd.DataFrame(corrected),
            use_container_width=True,
            hide_index=True
        )

    else:

        st.info("No confirmed remediated findings.")

    if (
        before_summary["failed"] > 0
        and corrected_count == before_summary["failed"]
        and after_summary["failed"] == 0
        and before_summary["errors"] == 0
        and after_summary["errors"] == 0
    ):
        st.success(
            "All initial non-compliant evaluations "
            "are now compliant."
        )


# ==================================================
# PAGE 4 - REPORTS AND EXPORTS
# ==================================================

elif page == "Reports & Exports":

    st.header("Reports & Exports")

    report_names = {
        "Before Remediation": "scan_before",
        "After Remediation": "scan_after",
        "Latest Scan": "scan_latest",
        "Historical Baseline": "baseline"
    }

    for label, filename in report_names.items():

        st.subheader(label)

        col1, col2 = st.columns(2)

        json_path = REPORTS_DIR / f"{filename}.json"
        csv_path = REPORTS_DIR / f"{filename}.csv"

        if json_path.exists():

            col1.download_button(
                label="Download JSON",
                data=json_path.read_bytes(),
                file_name=json_path.name,
                mime="application/json",
                key=f"{filename}_json"
            )

        if csv_path.exists():

            col2.download_button(
                label="Download CSV",
                data=csv_path.read_bytes(),
                file_name=csv_path.name,
                mime="text/csv",
                key=f"{filename}_csv"
            )

        st.divider()