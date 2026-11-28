"""
Generate CERT Evaluation Datasets with Controlled Anomaly Injection

This script creates evaluation datasets from logon_train.csv with subtle,
realistic anomaly patterns. Addresses the issue of too many alerts (3860/5000)
by using mixed anomaly patterns instead of all multi-dimensional.

Usage:
    python scripts/generate_cert_eval.py
"""

import os
import random
import sys

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from data_pipeline import map_cert_country, map_cert_device  # noqa: E402

# Set random seeds for reproducibility
random.seed(42)
np.random.seed(42)


def generate_cert_eval(source_csv, output_csv, n_rows, n_anomalies, offset_rows=0):
    """
    Generate CERT evaluation dataset with natural anomaly variance.

    Args:
        source_csv: Path to logon_train.csv (source of normal events)
        output_csv: Path to save evaluation dataset
        n_rows: Number of rows to generate
        n_anomalies: Exact number of anomalies to inject (for natural variance)
        offset_rows: Skip first N rows to get different subset

    Returns:
        DataFrame with Access Sentinel schema
    """
    print(f"\nGenerating {output_csv}...")
    print(f"  - Target size: {n_rows} events")
    print(f"  - Anomalies to inject: {n_anomalies} ({n_anomalies/n_rows*100:.1f}%)")
    print(f"  - Loading from row {offset_rows} of {source_csv}")

    # Load subset from source (skip header + offset rows, then read n_rows)
    if offset_rows > 0:
        df = pd.read_csv(source_csv, skiprows=range(1, offset_rows+1), nrows=n_rows)
    else:
        df = pd.read_csv(source_csv, nrows=n_rows)

    print(f"  - Loaded {len(df)} rows from source")

    # Create Access Sentinel schema mapping (same as load_cert)
    mapped = pd.DataFrame()
    mapped['user_id'] = df['user'].astype(str)
    mapped['timestamp'] = pd.to_datetime(df['date'], errors='coerce')

    # Device mapping (deterministic hash)
    mapped['device'] = df['pc'].map(map_cert_device)

    # Success mapping
    mapped['success'] = df['activity'].apply(
        lambda x: 1 if str(x).lower() in ('logon', 'login', 'success') else 0
    )

    # Country mapping (deterministic per user)
    mapped['country'] = mapped['user_id'].map(map_cert_country)

    mapped['resource'] = '/login'
    mapped['anomaly_label'] = 0

    # Inject SUBTLE anomalies with mixed patterns
    # n_anomalies is now passed as parameter for natural variance
    anomaly_indices = random.sample(range(len(mapped)), n_anomalies)

    pattern_counts = {'temporal_only': 0, 'geographic_only': 0, 'multi_dim': 0}

    for idx in anomaly_indices:
        mapped.at[idx, 'anomaly_label'] = 1

        # Randomly choose anomaly pattern (mixed to balance detection vs realism)
        # 29% temporal only, 14% geographic only, 57% multi-dimensional
        pattern_type = random.choice([
            'temporal_only', 'temporal_only',
            'geographic_only',
            'multi_dim', 'multi_dim', 'multi_dim', 'multi_dim'
        ])

        pattern_counts[pattern_type] += 1

        if pattern_type == 'temporal_only':
            # Only unusual hour (1-4 AM) - more extreme single feature anomaly
            unusual_hour = random.choice([1, 2, 3, 4])
            current_time = mapped.at[idx, 'timestamp']
            mapped.at[idx, 'timestamp'] = current_time.replace(hour=unusual_hour)

        elif pattern_type == 'geographic_only':
            # Only suspicious country jump - single feature anomaly
            mapped.at[idx, 'country'] = random.choice(['Russia', 'China'])
            # Also change device for stronger signal
            mapped.at[idx, 'device'] = random.choice(['Linux', 'Mobile'])

        elif pattern_type == 'multi_dim':
            # Multi-dimensional (stronger signals to stand out from CERT variance)
            unusual_hour = random.choice([1, 2, 3, 4])
            current_time = mapped.at[idx, 'timestamp']
            mapped.at[idx, 'timestamp'] = current_time.replace(hour=unusual_hour)
            mapped.at[idx, 'country'] = random.choice(['Russia', 'China'])
            mapped.at[idx, 'device'] = random.choice(['Linux', 'Mobile'])
            # 70% chance of failed login (stronger signal)
            if random.random() < 0.7:
                mapped.at[idx, 'success'] = 0

    # Sort by timestamp
    mapped = mapped.sort_values('timestamp', kind='mergesort').reset_index(drop=True)

    # Save as CERT schema (reverse mapping) WITH anomaly_label column
    cert_output = pd.DataFrame()
    cert_output['id'] = range(len(mapped))
    cert_output['date'] = mapped['timestamp'].dt.strftime('%m/%d/%Y %H:%M:%S')
    cert_output['user'] = mapped['user_id']

    # Reverse device hash (use device name as PC identifier)
    cert_output['pc'] = 'PC' + mapped['device'].astype(str)

    # Reverse activity mapping
    cert_output['activity'] = mapped['success'].apply(lambda x: 'Logon' if x == 1 else 'Logoff')

    # Keep the country column so injected geographic anomalies survive the round trip
    cert_output['country'] = mapped['country']

    # Add anomaly_label column for evaluation
    cert_output['anomaly_label'] = mapped['anomaly_label']

    # Save to CSV
    cert_output.to_csv(output_csv, index=False)

    print(f"  [OK] Generated {output_csv}")
    print(f"    - Total events: {len(cert_output)}")
    print(f"    - Anomalies: {cert_output['anomaly_label'].sum()} ({cert_output['anomaly_label'].sum()/len(cert_output)*100:.1f}%)")
    print(f"    - Pattern distribution:")
    for pattern, count in pattern_counts.items():
        pct = count / n_anomalies * 100 if n_anomalies > 0 else 0
        print(f"      - {pattern}: {count} ({pct:.1f}%)")

    return mapped


def main():
    """Generate both evaluation datasets."""
    source_csv = os.path.join(ROOT, 'data', 'logon_train.csv')

    # Check if source file exists
    if not os.path.exists(source_csv):
        print(f"ERROR: Source file not found: {source_csv}")
        print("Please ensure logon_train.csv exists in data/ directory")
        return

    print("=" * 60)
    print("CERT EVALUATION DATASET GENERATOR")
    print("=" * 60)
    print(f"Source: {source_csv}")
    print("Generating 2 evaluation datasets with controlled anomalies...")

    # Generate logon_test_5k.csv: 5000 rows, natural variance ~4-6% anomalies
    # Use rows 10000-15000 from logon_train.csv (skip first 10k used for training)
    generate_cert_eval(
        source_csv=source_csv,
        output_csv=os.path.join(ROOT, 'data', 'logon_test_5k.csv'),
        n_rows=5000,
        n_anomalies=random.randint(220, 280),  # Natural variance ~4.4-5.6%
        offset_rows=10000
    )

    # Generate logon_test_10k.csv: 10000 rows, natural variance ~4-6% anomalies
    # Use rows 20000-30000 from logon_train.csv (different subset)
    generate_cert_eval(
        source_csv=source_csv,
        output_csv=os.path.join(ROOT, 'data', 'logon_test_10k.csv'),
        n_rows=10000,
        n_anomalies=random.randint(440, 560),  # Natural variance ~4.4-5.6%
        offset_rows=20000
    )

    print("\n" + "=" * 60)
    print("GENERATION COMPLETE")
    print("=" * 60)
    print("Created files:")
    print("  - data/logon_test_5k.csv (5000 events, ~220-280 anomalies, natural variance)")
    print("  - data/logon_test_10k.csv (10000 events, ~440-560 anomalies, natural variance)")
    print("\nNext steps:")
    print("  1. Retrain CERT models:")
    print("     python train_models.py --mode=cert --cert-data=data/logon_train.csv --cert-eval=data/logon_test_5k.csv")
    print("  2. Launch app and test CERT mode:")
    print("     streamlit run app.py")


if __name__ == '__main__':
    main()
