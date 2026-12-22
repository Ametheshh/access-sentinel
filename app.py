"""
Access Sentinel - Streamlit Dashboard
AI-Powered Anomaly Detection for IAM Access Logs
"""

import os

import folium
import joblib
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import shap
import streamlit as st
from sklearn.metrics import precision_score, recall_score, f1_score
from streamlit_folium import st_folium
from tensorflow import keras

from data_pipeline import DataPipeline
from model_artifacts import verify_model_artifacts

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


# Page configuration
st.set_page_config(
    page_title="Access Sentinel",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ---------- Model & Data Loading (cached) ----------

@st.cache_resource
def load_models(mode='Synthetic'):
    """Load all models and artifacts (cached per mode)."""
    prefix = 'cert_' if mode == 'CERT' else ''
    try:
        model_dir = os.path.join(BASE_DIR, 'models')
        verify_model_artifacts(model_dir, 'cert' if mode == 'CERT' else 'synthetic')
        models = {
            'if': joblib.load(os.path.join(model_dir, f'{prefix}isolation_forest.pkl')),
            'ae': keras.models.load_model(os.path.join(model_dir, f'{prefix}autoencoder.keras')),
            'pipeline': DataPipeline.load(os.path.join(model_dir, f'{prefix}pipeline.pkl')),
            'thresholds': joblib.load(os.path.join(model_dir, f'{prefix}thresholds.pkl')),
        }
        # Built at load time rather than pickled: pickled explainers break across shap versions
        models['explainer'] = shap.TreeExplainer(models['if'])
        return models
    except Exception as e:
        st.error(f"Error loading {mode} models: {e}")
        st.info("Do not load changed artifacts until they have been retrained locally and `models/manifest.json` has been updated by the training script.")
        if mode == 'CERT':
            st.info("Run: `python train_models.py --mode=cert` to train CERT models.")
        else:
            st.info("Run: `python train_models.py` to train models first.")
        st.stop()


@st.cache_resource
def load_and_process_data(dataset='poisoned_10.csv', _mode='Synthetic'):
    """Load test data and compute risk scores (uses cache_resource for Keras models)."""
    models = load_models(_mode)
    pipeline = models['pipeline']

    # File existence check
    dataset_path = os.path.join(BASE_DIR, 'data', dataset)
    if not os.path.exists(dataset_path):
        st.error(f"Dataset not found: {dataset_path}")
        st.info(f"Available datasets: {os.listdir(os.path.join(BASE_DIR, 'data'))}")
        st.stop()

    # CERT mode: use load_cert() for proper schema mapping
    if _mode == 'CERT':
        df = DataPipeline.load_cert(
            dataset_path,
            inject_anomalies=True if 'test' in dataset.lower() else False,
            anomaly_rate=0.10
        )
    else:
        # Synthetic mode: direct CSV load
        df = pd.read_csv(dataset_path)
        df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')

    # Sort df the same way as prepare_for_training (which sorts by user_id, timestamp)
    # This ensures df rows and X rows are aligned
    df = df.sort_values(['user_id', 'timestamp'], kind='mergesort').reset_index(drop=True)

    X, y = pipeline.prepare_for_training(df, fit=False)

    # Validate input shape for models
    expected_features = len(pipeline.feature_names) if pipeline.feature_names else 32
    if X.shape[1] != expected_features:
        st.error(f"Feature shape mismatch: got {X.shape[1]}, expected {expected_features}")
        st.stop()

    df['risk_score'], df['if_score'], df['ae_error'] = score_events(X, models)
    return df, X, models


def score_events(X, models):
    """Ensemble risk score (0-100) from Isolation Forest + Autoencoder outputs."""
    if_scores = models['if'].score_samples(X)
    X_pred = models['ae'].predict(X, verbose=0)
    ae_errors = np.mean((X - X_pred) ** 2, axis=1)

    ae_threshold = models['thresholds'].get('ae_threshold_95', 1.0)
    if_normalized = (1 - if_scores) / 2
    ae_normalized = np.minimum(ae_errors / ae_threshold, 1.0)
    risk_scores = (if_normalized + ae_normalized) / 2 * 100
    return risk_scores, if_scores, ae_errors


# ---------- Sidebar ----------

st.sidebar.title("Access Sentinel")
st.sidebar.markdown("---")

# Data Mode Toggle
data_mode = st.sidebar.radio(
    "Data Mode",
    ["Synthetic", "CERT"],
    index=0,
    key='data_mode',
    help="Synthetic: pre-trained on synthetic IAM logs. CERT: pre-trained on CERT Insider Threat dataset."
)

# Dataset selector
if data_mode == 'CERT':
    available_datasets = ['logon_test_5k.csv', 'logon_test_10k.csv']
else:
    available_datasets = ['poisoned_10.csv', 'poisoned_5.csv', 'normal.csv']

dataset = st.sidebar.selectbox(
    "Select Dataset",
    available_datasets,
    index=0,
    key=f'selected_dataset_{data_mode}'
)

# Load models and data
with st.spinner("Loading models and data..."):
    df, X_features, models = load_and_process_data(dataset, _mode=data_mode)

# Dark/light mode toggle
dark_mode = st.sidebar.checkbox("Dark Mode", value=True, key='dark_mode')
plotly_template = "plotly_dark" if dark_mode else "plotly"

# Risk threshold (read-only display - slider removed for performance)
default_threshold = int(models['thresholds'].get('decision_threshold', 50))
risk_threshold = default_threshold  # Use optimized threshold
st.sidebar.markdown(f"**Risk Threshold:** `{risk_threshold}%` (optimized)")
st.sidebar.markdown("_To adjust: modify `models/thresholds.pkl` and reload_")

# ---------- Derived State ----------

filtered_df = df.copy()
# Ensure timestamp is datetime
if not pd.api.types.is_datetime64_any_dtype(filtered_df['timestamp']):
    filtered_df['timestamp'] = pd.to_datetime(filtered_df['timestamp'], errors='coerce')

filtered_df['ensemble_anomaly'] = (filtered_df['risk_score'] > risk_threshold).astype(int)
event_indices = filtered_df.index.tolist()  # Available to ALL tabs

# Live metrics on the selected dataset (only meaningful when it has labelled anomalies)
has_labels = 'anomaly_label' in filtered_df.columns and filtered_df['anomaly_label'].sum() > 0
if has_labels:
    y_true = filtered_df['anomaly_label'].astype(int)
    y_pred = filtered_df['ensemble_anomaly']
    live_f1 = f1_score(y_true, y_pred, zero_division=0)
    live_precision = precision_score(y_true, y_pred, zero_division=0)
    live_recall = recall_score(y_true, y_pred, zero_division=0)

st.sidebar.markdown("---")
st.sidebar.markdown(f"**Live metrics** on `{dataset}`")
if has_labels:
    c1, c2, c3 = st.sidebar.columns(3)
    c1.metric("F1", f"{live_f1:.2f}")
    c2.metric("Prec", f"{live_precision:.2f}")
    c3.metric("Recall", f"{live_recall:.2f}")
else:
    fpr = filtered_df['ensemble_anomaly'].mean()
    st.sidebar.metric("False-positive rate", f"{fpr:.1%}",
                      help="Dataset has no labelled anomalies, so every alert is a false positive.")

# ---------- Main Title ----------

st.title("Access Sentinel")
st.markdown("**Real-time IAM Access Anomaly Detection**")
st.markdown("---")

# ---------- Tabs ----------

tab1, tab2, tab3, tab4, tab5 = st.tabs([
    "Dashboard",
    "Details",
    "Map",
    "Simulator",
    "Autoencoder"
])


# ========== TAB 1: DASHBOARD ==========
with tab1:
    st.header("Overview Dashboard")

    # Enhanced metrics row (5 columns)
    col1, col2, col3, col4, col5 = st.columns(5)

    total_events = len(filtered_df)
    anomalies_flagged = int(filtered_df['ensemble_anomaly'].sum())
    # Prefer metrics on the dataset being viewed; fall back to training-time metrics
    model_f1 = live_f1 if has_labels else models['thresholds'].get('f1', 0.0)
    model_recall = live_recall if has_labels else models['thresholds'].get('recall', 0.0)
    model_precision = live_precision if has_labels else models['thresholds'].get('precision', 0.0)
    metric_note = "" if has_labels else " (train)"

    col1.metric("Total Events", f"{total_events:,}")
    col2.metric("Anomalies Flagged", f"{anomalies_flagged:,}")
    col3.metric(f"F1{metric_note}", f"{model_f1:.3f}")
    col4.metric(f"Recall{metric_note}", f"{model_recall:.3f}")
    col5.metric(f"Precision{metric_note}", f"{model_precision:.3f}")

    st.markdown("---")

    # Risk Score Timeline
    st.subheader("Risk Score Timeline")
    fig1 = px.scatter(
        filtered_df,
        x='timestamp',
        y='risk_score',
        color='risk_score',
        color_continuous_scale='Reds',
        hover_data=['user_id', 'country', 'device', 'resource', 'success'],
        title="Risk Score Over Time"
    )
    fig1.update_layout(template=plotly_template, height=400)
    fig1.add_hline(y=risk_threshold, line_dash="dash", line_color="red",
                   annotation_text=f"Threshold ({risk_threshold}%)")
    st.plotly_chart(fig1, use_container_width=True)

    # Risk Trend Line
    st.subheader("Risk Trend Over Time")
    try:
        trend_df = filtered_df.set_index('timestamp').resample('6h').agg(
            avg_risk=('risk_score', 'mean'),
            max_risk=('risk_score', 'max'),
            event_count=('risk_score', 'count')
        ).dropna().reset_index()

        if len(trend_df) > 1:
            fig_trend = px.line(
                trend_df, x='timestamp', y=['avg_risk', 'max_risk'],
                title="Risk Score Trend (6-Hour Buckets)",
                labels={'value': 'Risk Score (%)', 'timestamp': 'Time'}
            )
            fig_trend.add_hline(y=risk_threshold, line_dash="dash", line_color="red",
                               annotation_text=f"Threshold ({risk_threshold}%)")
            fig_trend.update_layout(template=plotly_template, height=350)
            st.plotly_chart(fig_trend, use_container_width=True)
    except Exception as e:
        st.warning(f"Could not render trend chart: {e}")

    # Hourly heatmap
    st.subheader("Risk Heatmap: Hour x Day of Week")
    try:
        heatmap_df = filtered_df.copy()
        heatmap_df['hour'] = heatmap_df['timestamp'].dt.hour
        heatmap_df['day_of_week'] = heatmap_df['timestamp'].dt.dayofweek

        pivot = heatmap_df.pivot_table(
            values='risk_score',
            index='day_of_week',
            columns='hour',
            aggfunc='mean'
        )

        day_names = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']
        pivot.index = [day_names[i] if i < len(day_names) else str(i) for i in pivot.index]

        fig2 = px.imshow(
            pivot,
            labels=dict(x="Hour of Day", y="Day of Week", color="Avg Risk (%)"),
            title="Average Risk Score by Time",
            color_continuous_scale='Reds'
        )
        fig2.update_layout(template=plotly_template, height=400)
        st.plotly_chart(fig2, use_container_width=True)
    except Exception as e:
        st.warning(f"Could not render heatmap: {e}")


# ========== TAB 2: DETAILS ==========
with tab2:
    st.header("Event Details & Explanations")

    # Sortable event table
    st.subheader("Event Log")
    try:
        display_cols = ['timestamp', 'user_id', 'country', 'device', 'resource',
                       'success', 'risk_score', 'if_score', 'ae_error']
        available_cols = [c for c in display_cols if c in filtered_df.columns]
        display_df = filtered_df[available_cols].sort_values('risk_score', ascending=False).copy()

        if 'success' in display_df.columns:
            display_df['success'] = display_df['success'].map({1: 'Yes', 0: 'No'})
        if 'risk_score' in display_df.columns:
            display_df['risk_score'] = display_df['risk_score'].round(1)
        if 'if_score' in display_df.columns:
            display_df['if_score'] = display_df['if_score'].round(3)
        if 'ae_error' in display_df.columns:
            display_df['ae_error'] = display_df['ae_error'].round(6)

        st.dataframe(display_df, use_container_width=True, height=400)
    except Exception as e:
        st.error(f"Error displaying event log: {e}")

    st.markdown("---")

    # SHAP explanation
    st.subheader("SHAP Explanation: Why was this event flagged?")

    if len(event_indices) > 0:
        selected_idx = st.selectbox(
            "Select Event for Explanation",
            options=event_indices,
            format_func=lambda x: f"Event {x} - Risk: {filtered_df.loc[x, 'risk_score']:.1f}% - User: {filtered_df.loc[x, 'user_id']}",
            key="details_event_selector"
        )

        if selected_idx is not None:
            col1, col2 = st.columns([2, 1])

            # Initialize shap_values before try block to avoid NameError
            shap_values = None

            with col1:
                try:
                    with st.spinner("Computing SHAP explanation..."):
                        X_event = X_features[selected_idx:selected_idx + 1]
                        shap_values = models['explainer'](X_event)

                        fig, ax = plt.subplots(figsize=(10, 6))
                        shap.plots.waterfall(shap_values[0], show=False)
                        st.pyplot(fig, use_container_width=True)
                        plt.close(fig)
                except Exception as e:
                    st.error(f"Error generating SHAP plot: {e}")

            with col2:
                st.markdown("**Event Details:**")
                try:
                    event = filtered_df.loc[selected_idx]
                    st.write(f"**User:** {event.get('user_id', 'N/A')}")
                    st.write(f"**Time:** {event.get('timestamp', 'N/A')}")
                    st.write(f"**Country:** {event.get('country', 'N/A')}")
                    st.write(f"**Device:** {event.get('device', 'N/A')}")
                    st.write(f"**Resource:** {event.get('resource', 'N/A')}")
                    st.write(f"**Success:** {'Yes' if event.get('success', 0) == 1 else 'No'}")
                    st.write(f"**Risk Score:** {event.get('risk_score', 0):.1f}%")

                    if event.get('risk_score', 0) > risk_threshold:
                        st.error("ANOMALY DETECTED")
                    else:
                        st.success("Normal Activity")
                except Exception as e:
                    st.error(f"Error displaying event details: {e}")

            # Feature contributions table
            st.subheader("Top Feature Contributions")
            try:
                feature_names = models['pipeline'].feature_names
                if feature_names is not None and shap_values is not None and len(feature_names) > 0:
                    sv = shap_values[0].values if hasattr(shap_values[0], 'values') else shap_values[0]
                    # Ensure lengths match to avoid index errors
                    min_len = min(len(feature_names), len(sv))
                    contributions = pd.DataFrame({
                        'Feature': feature_names[:min_len],
                        'SHAP Value': sv[:min_len]
                    })
                    contributions['Abs SHAP'] = contributions['SHAP Value'].abs()
                    contributions = contributions.sort_values('Abs SHAP', ascending=False).head(10)
                    contributions = contributions[['Feature', 'SHAP Value']]
                    st.dataframe(contributions, use_container_width=True)
            except Exception as e:
                st.error(f"Error displaying contributions: {e}")
    else:
        st.info("No events to display with current filters.")


# ========== TAB 3: MAP ==========
with tab3:
    st.header("Geographic Visualization")

    country_coords = {
        'USA': [39.83, -98.58],
        'India': [20.59, 78.96],
        'UK': [55.38, -3.44],
        'Germany': [51.17, 10.45],
        'China': [35.86, 104.20],
        'Russia': [61.52, 105.32],
        'Brazil': [-14.24, -51.93],
        'Australia': [-25.27, 133.78]
    }

    m = folium.Map(location=[20, 0], zoom_start=2)

    # Aggregate by country for performance (instead of iterrows over 5000 rows)
    try:
        country_agg = filtered_df.groupby('country').agg(
            total_events=('risk_score', 'count'),
            high_risk_events=('ensemble_anomaly', 'sum'),
            avg_risk=('risk_score', 'mean'),
            max_risk=('risk_score', 'max')
        ).reset_index()

        for _, row in country_agg.iterrows():
            if row['country'] in country_coords:
                ratio = row['high_risk_events'] / row['total_events'] if row['total_events'] > 0 else 0
                if ratio > 0.1:
                    color = 'red'
                elif ratio > 0.01:
                    color = 'orange'
                else:
                    color = 'green'
                radius = max(5, min(30, row['total_events'] / 50))

                folium.CircleMarker(
                    location=country_coords[row['country']],
                    radius=radius,
                    color=color,
                    fill=True,
                    fillColor=color,
                    fillOpacity=0.6,
                    popup=folium.Popup(
                        f"<b>{row['country']}</b><br>"
                        f"Events: {int(row['total_events'])}<br>"
                        f"High Risk: {int(row['high_risk_events'])}<br>"
                        f"Avg Risk: {row['avg_risk']:.1f}%<br>"
                        f"Max Risk: {row['max_risk']:.1f}%",
                        max_width=200
                    )
                ).add_to(m)
    except Exception as e:
        st.warning(f"Could not aggregate map data: {e}")

    # Render map with spinner
    with st.spinner("Rendering map..."):
        st_folium(m, width=1200, height=600)

    col1, col2 = st.columns(2)
    with col1:
        st.markdown("**Risk Color Guide:**")
        st.markdown("Red: High Risk Proportion (>10%)")
        st.markdown("Orange: Moderate Risk (1-10%)")
        st.markdown("Green: Low Risk (<1%)")
    with col2:
        st.markdown("**Statistics:**")
        n_high = int(filtered_df['ensemble_anomaly'].sum())
        n_normal = total_events - n_high
        st.write(f"High Risk Events: {n_high}")
        st.write(f"Normal Events: {n_normal}")


# ========== TAB 4: SIMULATOR ==========
with tab4:
    st.header("Anomaly Detection Simulator")
    st.markdown("Test the detection system with custom events")

    # CSV upload section
    st.subheader("Upload Access Logs (CSV)")
    uploaded_file = st.file_uploader("Choose a CSV file", type=['csv'])

    if uploaded_file is not None:
        try:
            new_df = pd.read_csv(uploaded_file)

            # Validate and transform columns based on mode
            if data_mode == 'CERT':
                # For CERT mode, accept raw CERT schema and transform it
                cert_cols = ['user', 'date', 'pc', 'activity']
                transformed_cols = ['user_id', 'timestamp', 'country', 'success', 'device', 'resource']

                if all(c in new_df.columns for c in cert_cols):
                    # Raw CERT CSV detected - transform it using load_cert()
                    st.info("Detected raw CERT format. Transforming columns...")

                    new_df = DataPipeline.load_cert(new_df)
                    st.success("Transformed to Access Sentinel schema")

                elif not all(c in new_df.columns for c in transformed_cols):
                    # Neither raw CERT nor transformed schema
                    st.error("For CERT mode, CSV must have either:")
                    st.error(f"  - **Raw CERT columns**: {cert_cols}")
                    st.error(f"  - **Transformed columns**: {transformed_cols}")
                    st.error(f"Your CSV has: {list(new_df.columns)}")
                    st.stop()
            else:
                # Synthetic mode - expect transformed schema only
                required_cols = ['user_id', 'timestamp', 'country', 'success', 'device', 'resource']
                missing = [c for c in required_cols if c not in new_df.columns]
                if missing:
                    st.error(f"Missing required columns: {missing}")
                    st.error(f"Your CSV has: {list(new_df.columns)}")
                    st.stop()

            # Ensure timestamp is datetime
            new_df['timestamp'] = pd.to_datetime(new_df['timestamp'], errors='coerce')
            n_bad_ts = new_df['timestamp'].isna().sum()
            if n_bad_ts > 0:
                st.warning(f"{n_bad_ts} timestamps could not be parsed and were dropped.")
                new_df = new_df.dropna(subset=['timestamp'])

            st.success(f"Loaded {len(new_df)} events")

            if st.button("Analyze Uploaded Logs"):
                with st.spinner("Processing..."):
                    try:
                        # The pipeline sorts by (user_id, timestamp); sort first so the
                        # scores line up with the right rows.
                        new_df = new_df.sort_values(['user_id', 'timestamp'], kind='mergesort').reset_index(drop=True)
                        X_new, _ = models['pipeline'].prepare_for_training(new_df, fit=False)
                        risk_scores, _, _ = score_events(X_new, models)

                        new_df['risk_score'] = risk_scores
                        new_df['anomaly'] = (risk_scores > risk_threshold).astype(int)

                        st.subheader("Analysis Results")
                        n_anomalies = int(new_df['anomaly'].sum())
                        st.write(f"Anomalies detected: {n_anomalies} / {len(new_df)}")
                        st.dataframe(new_df, use_container_width=True)
                    except Exception as e:
                        st.error(f"Error during analysis: {e}")

        except Exception as e:
            st.error(f"Error reading file: {e}")

    st.divider()

    # Manual event injection
    st.subheader("Inject Single Event")

    col1, col2 = st.columns(2)

    with col1:
        user_id = st.text_input("User ID", "user_001")
        timestamp_str = st.text_input("Timestamp", "2024-01-15 14:30:00")
        country = st.selectbox("Country", ['USA', 'India', 'UK', 'Germany', 'China', 'Russia', 'Brazil', 'Australia'],
                              key="sim_country")
        success = st.selectbox("Success", [1, 0], format_func=lambda x: 'Yes' if x == 1 else 'No',
                              key="sim_success")

    with col2:
        device = st.selectbox("Device", ['Windows', 'Mac', 'Linux', 'Mobile'], key="sim_device")
        resource = st.selectbox("Resource", ['/home', '/api', '/reports', '/admin', '/billing'], key="sim_resource")

    if st.button("Detect Anomaly"):
        try:
            # Parse timestamp string to datetime
            parsed_ts = pd.to_datetime(timestamp_str)

            event_df = pd.DataFrame([{
                'user_id': user_id,
                'timestamp': parsed_ts,
                'country': country,
                'success': success,
                'device': device,
                'resource': resource,
                'anomaly_label': 0
            }])

            X_event, _ = models['pipeline'].prepare_for_training(event_df, fit=False)
            risk_scores, if_scores, ae_errors = score_events(X_event, models)
            risk_score, if_score, ae_error = float(risk_scores[0]), float(if_scores[0]), float(ae_errors[0])

            col1, col2, col3 = st.columns(3)
            col1.metric("IF Score", f"{if_score:.3f}")
            col2.metric("AE Error", f"{ae_error:.6f}")
            col3.metric("Risk Score", f"{risk_score:.1f}%")

            st.markdown("---")

            if risk_score > risk_threshold:
                st.error("ANOMALY DETECTED")
                st.warning(f"Risk score ({risk_score:.1f}%) exceeds threshold ({risk_threshold}%)")
            else:
                st.success("Normal Activity")
                st.info(f"Risk score ({risk_score:.1f}%) is below threshold ({risk_threshold}%)")

        except ValueError as ve:
            st.error(f"Invalid timestamp format: {ve}. Use format: YYYY-MM-DD HH:MM:SS")
        except Exception as e:
            st.error(f"Error processing event: {e}")


# ========== TAB 5: AUTOENCODER ==========
with tab5:
    st.header("Autoencoder Reconstruction Analysis")

    if len(event_indices) > 0:
        selected_idx_ae = st.selectbox(
            "Select Event",
            options=event_indices,
            format_func=lambda x: f"Event {x} - Risk: {filtered_df.loc[x, 'risk_score']:.1f}%",
            key="ae_selector"
        )

        if selected_idx_ae is not None:
            try:
                X_original = X_features[selected_idx_ae]
                X_reconstructed = models['ae'].predict(X_original.reshape(1, -1), verbose=0)[0]
                errors = np.abs(X_original - X_reconstructed)

                st.subheader("Reconstruction Error by Feature")
                feature_names = models['pipeline'].feature_names
                if feature_names is None:
                    feature_names = [f"Feature_{i}" for i in range(len(errors))]

                fig = go.Figure(go.Bar(
                    x=feature_names[:len(errors)],
                    y=errors[:len(feature_names)],
                    marker_color=errors[:len(feature_names)],
                    marker_colorscale='Reds',
                    text=[f"{e:.4f}" for e in errors[:len(feature_names)]],
                    textposition='auto'
                ))
                fig.update_layout(
                    title="Reconstruction Error per Feature",
                    xaxis_title="Feature",
                    yaxis_title="Absolute Error",
                    template=plotly_template,
                    height=500
                )
                st.plotly_chart(fig, use_container_width=True)

                st.subheader("Feature Comparison")
                n_features = min(len(feature_names), len(X_original), len(X_reconstructed), len(errors))
                comparison = pd.DataFrame({
                    'Feature': feature_names[:n_features],
                    'Original': X_original[:n_features],
                    'Reconstructed': X_reconstructed[:n_features],
                    'Error': errors[:n_features]
                }).sort_values('Error', ascending=False)

                st.dataframe(comparison, use_container_width=True)

                col1, col2, col3 = st.columns(3)
                col1.metric("Total Error", f"{errors.sum():.4f}")
                col2.metric("Mean Error", f"{errors.mean():.4f}")
                col3.metric("Max Error", f"{errors.max():.4f}")

            except Exception as e:
                st.error(f"Error in autoencoder analysis: {e}")
    else:
        st.info("No events to display with current filters.")


# ========== ALERT CENTER ==========
st.markdown("---")
with st.expander("Alert Center", expanded=False):
    high_risk = filtered_df[filtered_df['risk_score'] > risk_threshold].sort_values('risk_score', ascending=False)

    if len(high_risk) > 0:
        st.warning(f"{len(high_risk)} high-risk events detected!")

        # Export button
        csv_data = high_risk.to_csv(index=False)
        st.download_button(
            label="Export Alerts as CSV",
            data=csv_data,
            file_name="access_sentinel_alerts.csv",
            mime="text/csv"
        )

        for _, row in high_risk.head(10).iterrows():
            st.error(
                f"**{row['user_id']}** | Risk: {row['risk_score']:.1f}% | "
                f"{row['timestamp']} | {row['country']} | {row['device']} | {row['resource']}"
            )

        if len(high_risk) > 10:
            st.info(f"... and {len(high_risk) - 10} more high-risk events")
    else:
        st.success("No high-risk anomalies detected.")

# Footer
st.markdown("---")
st.caption("Access Sentinel - AI-Powered Anomaly Detection for IAM Access Logs")
