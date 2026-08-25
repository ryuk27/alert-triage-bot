import json
import os
import pandas as pd
import streamlit as st

st.set_page_config(page_title="Alert Triage Bot Dashboard", layout="wide")
st.title("Alert Severity Auto-Triage Bot")
st.caption("NOC-style triage dashboard - rule-based + AI-assisted decisions")

# --- Decision log ---
if os.path.isfile("triage_log.csv"):
    df = pd.read_csv("triage_log.csv")
    col1, col2, col3 = st.columns(3)
    col1.metric("Total Alerts Logged", len(df))
    col2.metric("P1 Alerts", len(df[df["severity"] == "P1"]))
    col3.metric("AI-Assisted Decisions", len(df[df["source"] == "ai"]))

    st.subheader("Severity Distribution")
    severity_counts = df["severity"].value_counts().sort_index()
    st.bar_chart(severity_counts)

    st.subheader("Full Decision Log")
    st.dataframe(
        df.sort_values("timestamp", ascending=False), use_container_width=True
    )
else:
    st.warning(
        "No triage_log.csv found yet - run triage.py or ai_triage.py first."
    )

# --- Evaluation results, if available ---
if os.path.isfile("evaluation_results.json"):
    st.divider()
    st.subheader("Accuracy vs Synthetic Ground Truth")
    with open("evaluation_results.json") as f:
        eval_data = json.load(f)

    c1, c2 = st.columns(2)
    c1.metric("Rule-Based Accuracy", f"{eval_data['rule_accuracy_pct']}%")
    c2.metric("AI-Assisted Accuracy", f"{eval_data['ai_accuracy_pct']}%")

    eval_df = pd.DataFrame(eval_data["rows"])
    st.dataframe(eval_df, use_container_width=True)
