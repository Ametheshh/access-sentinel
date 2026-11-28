<div align="center">

# 🛡️ Access Sentinel

### AI-powered anomaly detection for identity & access logs

Spot compromised credentials, insider threats and privilege abuse in IAM authentication logs, with an explanation for every alert.

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![TensorFlow](https://img.shields.io/badge/TensorFlow-2.21-FF6F00?logo=tensorflow&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.9-F7931E?logo=scikitlearn&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-1.67-FF4B4B?logo=streamlit&logoColor=white)
![SHAP](https://img.shields.io/badge/Explainability-SHAP-8A2BE2)

**🥉 3rd place · Saviynt problem statement · NIT Karnataka (NITK), Surathkal**

</div>

---

## About

Access Sentinel was built for a hackathon at **NITK Surathkal** in response to a problem statement from **Saviynt**: detect anomalous user access behaviour in real time from authentication and authorization logs. It placed **3rd**.

It's an unsupervised ensemble, an **Isolation Forest** plus an **Autoencoder**, trained only on normal behaviour. It turns each login event into a **0–100% risk score** and explains every flag with **SHAP**. Everything is explored through an interactive **Streamlit** dashboard.

### What it catches

| Threat | Signals used |
|---|---|
| 🔑 **Compromised credentials** | Country jumps, impossible travel, unusual device |
| 🕵️ **Insider threats** | Off-hours access, deviation from the user's own baseline |
| 🔓 **Privilege abuse** | Access to `/admin`, `/billing` outside the user's normal resources |
| 💥 **Account takeover / credential stuffing** | Login bursts, failure spikes, rapid device switching |

## Results

Measured with the models bundled in [`models/`](models/):

| Dataset | Events | Anomalies | F1 | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| `poisoned_10.csv` (synthetic) | 5,027 | 10.5% | **0.871** | 0.819 | 0.930 |
| `poisoned_5.csv` (synthetic) | 5,033 | 5.6% | **0.785** | 0.690 | 0.912 |
| `normal.csv` (synthetic, clean) | 5,000 | 0% | — | FPR **2.2%** | — |
| `logon_test_5k.csv` (CERT) | 5,000 | 5.2% | 0.383 | 0.258 | 0.742 |
| `logon_test_10k.csv` (CERT) | 10,000 | 4.7% | 0.380 | 0.252 | 0.760 |

> **Why is CERT lower?** The CERT Insider Threat logs carry a lot of legitimate "weird" behaviour (night shifts, weekend work, logoffs counted as non-successes), and the only real signals are user, PC, time and logon/logoff. The CERT model is deliberately tuned for **high recall** (~75% of threats caught) at the cost of more alerts. That's a realistic picture of a SOC queue, not a toy benchmark.

## Architecture

```mermaid
flowchart LR
    A[data_generation.py<br/>100 user personas<br/>+ injected attacks] --> B
    C[(CERT logon.csv)] --> B
    B[data_pipeline.py<br/>33 engineered features] --> D[train_models.py]
    D --> E[Isolation Forest]
    D --> F[Autoencoder]
    E --> G{Ensemble<br/>risk score}
    F --> G
    G --> H[app.py<br/>Streamlit dashboard<br/>+ SHAP explanations]
```

### Risk scoring

```
IF_norm    = (1 - IF_score) / 2                    # IF scores are negative for outliers
AE_norm    = min(AE_error / AE_p95_threshold, 1)   # reconstruction error, capped
risk_score = 100 * (IF_norm + AE_norm) / 2
```

- **Isolation Forest** isolates *global outliers*: events that are easy to separate from everything else.
- **Autoencoder** learns the *manifold of normal behaviour*. Subtle feature combinations it can't reconstruct get a high error.
- The **decision threshold** comes from a grid search (40–99%) that maximises F1 on `poisoned_10.csv` while keeping the false-positive rate on clean data **below 5%**.

### Feature engineering (33 features)

| Category | # | Features |
|---|---:|---|
| Temporal | 4 | `hour`, `day_of_week`, `is_weekend`, `is_business_hours` |
| Behavioural | 7 | `success`, `user_login_count_1h`, `user_failure_rate_24h`, `user_country_diversity_24h`, `user_device_switches_24h`, `time_since_last_login_hours`, `country_change_flag` |
| User baseline deviation | 5 | `hour_dev_from_user_avg`, `is_unusual_country`, `is_unusual_device`, `is_unusual_resource`, `success_rate_deviation` |
| One-hot categoricals | 17 | country (8), device (4), resource (5) |

Behavioural features do most of the work. Velocity, consistency and failure patterns separate real attacks from ordinary variance, including the **"serial killer"** bursts: 8–12 rapid events from a foreign country on a new device, hammering `/admin`.

## Dashboard

| Tab | What you get |
|---|---|
| **Dashboard** | KPIs, risk timeline, 6-hour risk trend, hour × weekday heatmap |
| **Details** | Sortable event log and a **SHAP waterfall** for any event: *why* it was flagged |
| **Map** | Folium world map with risk aggregated per country |
| **Simulator** | Upload a CSV of logs, or craft a single event and score it live |
| **Autoencoder** | Per-feature reconstruction error for any event |
| **Alert Center** | Top alerts with **CSV export** |

The sidebar switches between **Synthetic** and **CERT** models at runtime and shows **live F1 / precision / recall** on the selected dataset.

## Quick start

```bash
git clone https://github.com/HexMystic/access-sentinel.git
cd access-sentinel

python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

streamlit run app.py
```

Pre-trained models and datasets are included, so the dashboard opens at `http://localhost:8501` with no extra steps.

### Rebuild everything from scratch

```bash
python data_generation.py              # synthetic logs -> data/normal.csv, poisoned_5.csv, poisoned_10.csv
python train_models.py                 # synthetic models -> models/*.pkl, autoencoder.keras

python scripts/generate_cert_eval.py   # CERT eval sets with injected anomalies
python train_models.py --mode=cert     # CERT models -> models/cert_*
```

Training takes a few minutes on a CPU.

## Try it

In the **Simulator** tab, compare:

| Event | Expected |
|---|---|
| `user_001` · 14:00 · USA · Windows · `/home` · success | ✅ Normal |
| `user_001` · 03:00 · Russia · Linux · `/admin` · **failed** | 🚨 Anomaly (~90% risk) |

## Data

**Synthetic** ([`data_generation.py`](data_generation.py)): 100 users across 4 personas (office workers, engineers, executives, remote staff), each with their own hours, countries, devices and resources. Anomalies are multi-dimensional: off-hours access, a suspicious country, an unusual device, privilege escalation (80%) and failed logins (70%). On top of that come the "serial killer" burst attacks.

**CERT**: a subset of the [CERT Insider Threat dataset](https://kilthub.cmu.edu/articles/dataset/Insider_Threat_Test_Dataset/12841247) (Carnegie Mellon University) `logon.csv`, mapped to the same schema:

| CERT | Access Sentinel |
|---|---|
| `user` | `user_id` |
| `date` | `timestamp` |
| `activity` (Logon / Logoff) | `success` (1 / 0) |
| `pc` | `device` (stable hash → Windows / Mac / Linux / Mobile) |
| — | `country` (stable per-user simulation), `resource = /login` |

The evaluation sets (`logon_test_*.csv`) inject ~5% anomalies: 57% multi-dimensional, 29% temporal-only and 14% geographic-only.

## Project structure

```
access-sentinel/
├── app.py                     Streamlit dashboard
├── data_pipeline.py           Feature engineering, user baselines, CERT loader
├── data_generation.py         Synthetic IAM log + attack generator
├── train_models.py            IF + AE training, threshold grid search
├── scripts/
│   └── generate_cert_eval.py  CERT evaluation sets with injected anomalies
├── data/                      Synthetic + CERT datasets
├── models/                    Pre-trained models (synthetic + cert_*)
└── requirements.txt
```

## Troubleshooting

| Problem | Fix |
|---|---|
| `Error loading ... models` | Run `python train_models.py` (add `--mode=cert` for CERT) |
| `Dataset not found` | Run `python data_generation.py` |
| Pickle / version errors loading models | Install the exact versions in `requirements.txt`, or retrain |
| First load is slow | Feature engineering takes a few seconds; later loads are cached |

## Tech stack

**ML:** scikit-learn (Isolation Forest), TensorFlow / Keras (Autoencoder) · **Explainability:** SHAP · **Dashboard:** Streamlit, Plotly, Folium · **Data:** pandas, NumPy

---

<div align="center">
Built for the Saviynt problem statement at NITK Surathkal · 🥉 3rd place
</div>
