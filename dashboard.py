import streamlit as st
import pandas as pd
import plotly.express as px
from src.anomaly_engine import analyze_logs

st.set_page_config(page_title="CyberMetrics-AI | Security & GRC Suite", layout="wide")

st.title("🛡️ CyberMetrics-AI: Telemetría & Dashboard de Riesgo GRC")
st.markdown("---")

df = analyze_logs("data/security_logs.csv")

col1, col2, col3, col4 = st.columns(4)
total_events = len(df)
threats_detected = len(df[df['is_threat'] == 'AMENAZA'])
risk_score = round((threats_detected / total_events) * 100, 1)

col1.metric("Eventos Analizados", total_events)
col2.metric("Amenazas Detectadas", threats_detected, delta_color="inverse")
col3.metric("Nivel de Riesgo Operativo", f"{risk_score}%")
col4.metric("Estado ISO 27001", "ALERTA" if risk_score > 15 else "CONFORME")

st.markdown("### 📊 Detección de Anomalías por Machine Learning")

fig = px.scatter(
    df, 
    x="bytes_transferred", 
    y="failed_logins", 
    color="is_threat", 
    hover_data=["source_ip", "protocol"],
    title="Anomalías por Volumen de Datos e Intentos Fallidos de Login",
    color_discrete_map={"NORMAL": "#34d399", "AMENAZA": "#ef4444"}
)
st.plotly_chart(fig, use_container_width=True)

st.markdown("### 📋 Registro de Incidentes Detectados")
st.dataframe(df.sort_values(by="is_threat", ascending=True), use_container_width=True)
