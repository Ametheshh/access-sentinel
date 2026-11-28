"""
Data Pipeline Module for Access Sentinel
Handles feature engineering, user baseline computation, and preprocessing.
"""

import os
import random
import zlib

import joblib
import numpy as np
import pandas as pd
from sklearn.preprocessing import MinMaxScaler

CERT_DEVICES = ['Windows', 'Mac', 'Linux', 'Mobile']
CERT_COUNTRIES = ['USA', 'India', 'UK', 'Germany', 'China', 'Russia', 'Brazil', 'Australia']

# Full category vocabulary for one-hot encoding (see encode_categoricals)
KNOWN_CATEGORIES = {
    'country': CERT_COUNTRIES,
    'device': CERT_DEVICES,
    'resource': ['/home', '/api', '/reports', '/admin', '/billing'],
}


def stable_hash(value):
    """Deterministic string hash.

    Python's built-in hash() is salted per process (PYTHONHASHSEED), so using it
    for feature mapping gives different results at training and inference time.
    """
    return zlib.crc32(str(value).encode('utf-8'))


def map_cert_device(pc):
    """Map a CERT PC id to a device type (honours 'PC<Device>' ids from eval files)."""
    pc = str(pc)
    if pc.startswith('PC') and pc[2:] in CERT_DEVICES:
        return pc[2:]
    return CERT_DEVICES[stable_hash(pc) % len(CERT_DEVICES)]


def map_cert_country(user_id):
    """Simulate a home country for a CERT user, deterministically."""
    return CERT_COUNTRIES[stable_hash(user_id) % len(CERT_COUNTRIES)]


class DataPipeline:
    """
    Complete data preprocessing pipeline for IAM access logs.
    Transforms raw logs into feature matrix suitable for ML models.
    """

    def __init__(self):
        self.scaler = MinMaxScaler()
        self.user_stats = None  # User baseline statistics
        self.feature_names = None  # List of all feature names
        self.categorical_columns = None  # Columns that were one-hot encoded
        self.expected_columns = None

    def load_logs(self, filepath):
        """Load IAM access logs from CSV."""
        print(f"Loading logs from {filepath}...")
        df = pd.read_csv(filepath)
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        print(f"Loaded {len(df)} logs")
        return df

    def engineer_temporal_features(self, df):
        """Extract temporal features from timestamp."""
        df = df.copy()
        df['hour'] = df['timestamp'].dt.hour
        df['day_of_week'] = df['timestamp'].dt.dayofweek
        df['is_weekend'] = (df['day_of_week'] >= 5).astype(int)
        df['is_business_hours'] = ((df['hour'] >= 8) & (df['hour'] < 18)).astype(int)
        return df

    def engineer_behavioral_features(self, df):
        """Compute user behavioral aggregates over time windows (vectorized)."""
        df = df.copy()
        df = df.sort_values(['user_id', 'timestamp'], kind='mergesort').reset_index(drop=True)

        # 1. time_since_last_login_hours
        prev_ts = df.groupby('user_id')['timestamp'].shift(1)
        df['time_since_last_login_hours'] = (
            (df['timestamp'] - prev_ts).dt.total_seconds() / 3600
        ).fillna(0.0)

        # 2. country_change_flag: 1 if country differs from previous event for this user
        prev_country = df.groupby('user_id')['country'].shift(1)
        df['country_change_flag'] = (prev_country != df['country']).astype(int)
        df.loc[prev_country.isna(), 'country_change_flag'] = 0

        # For time-based rolling, use per-user vectorized rolling.
        # groupby + rolling with time window returns values in sorted (user_id, timestamp) order,
        # which matches our df since we sorted it that way above.
        df_indexed = df.set_index('timestamp')

        # 3. user_login_count_1h
        login_counts = df_indexed.groupby('user_id')['success'].rolling('1h', min_periods=1).count()
        df['user_login_count_1h'] = (login_counts.values - 1).clip(min=0)

        # 4. user_failure_rate_24h
        failure_flag = 1 - df_indexed['success']
        failure_flag.name = 'failure'
        df_fail = df_indexed[['user_id']].copy()
        df_fail['failure'] = failure_flag.values
        rolling_fail = df_fail.groupby('user_id')['failure'].rolling('24h', min_periods=1).mean()
        df['user_failure_rate_24h'] = np.nan_to_num(rolling_fail.values, nan=0.0)

        # 5. user_country_diversity_24h
        country_codes = df['country'].astype('category').cat.codes.astype(float)
        df_cc = df_indexed[['user_id']].copy()
        df_cc['country_code'] = country_codes.values
        diversity = df_cc.groupby('user_id')['country_code'].rolling(
            '24h', min_periods=1
        ).apply(lambda x: len(set(x.astype(int))), raw=False)
        df['user_country_diversity_24h'] = np.nan_to_num(diversity.values, nan=1.0).astype(int)

        # 6. user_device_switches_24h
        device_changed = (df.groupby('user_id')['device'].shift(1) != df['device']).astype(float)
        device_changed = device_changed.fillna(0)
        df_dc = df_indexed[['user_id']].copy()
        df_dc['device_changed'] = device_changed.values
        switches = df_dc.groupby('user_id')['device_changed'].rolling('24h', min_periods=1).sum()
        df['user_device_switches_24h'] = np.nan_to_num(switches.values, nan=0.0).astype(int)

        return df

    def compute_user_baselines(self, df):
        """Compute user baseline statistics for normal behavior."""
        print("Computing user baseline statistics...")

        user_stats = df.groupby('user_id').agg({
            'hour': 'mean',
            'success': 'mean',
        }).to_dict()

        user_country = df.groupby('user_id')['country'].apply(lambda x: x.mode()[0] if len(x.mode()) > 0 else 'USA')
        user_device = df.groupby('user_id')['device'].apply(lambda x: x.mode()[0] if len(x.mode()) > 0 else 'Windows')
        user_resource = df.groupby('user_id')['resource'].apply(lambda x: x.mode()[0] if len(x.mode()) > 0 else '/home')

        self.user_stats = {
            'hour_mean': user_stats['hour'],
            'success_mean': user_stats['success'],
            'country_mode': user_country.to_dict(),
            'device_mode': user_device.to_dict(),
            'resource_mode': user_resource.to_dict()
        }

        print(f"Computed baselines for {len(user_country)} users")
        return self.user_stats

    def add_user_deviation_features(self, df):
        """Add features measuring deviation from user's baseline behavior."""
        if self.user_stats is None:
            raise ValueError("User statistics not computed. Run compute_user_baselines() first.")

        df = df.copy()

        stats = self.user_stats
        users = df['user_id']

        hour_mean = users.map(stats['hour_mean']).fillna(12)
        df['hour_dev_from_user_avg'] = (df['hour'] - hour_mean).abs() / 12
        df['is_unusual_country'] = (df['country'] != users.map(stats['country_mode']).fillna('USA')).astype(int)
        df['is_unusual_device'] = (df['device'] != users.map(stats['device_mode']).fillna('Windows')).astype(int)
        df['is_unusual_resource'] = (df['resource'] != users.map(stats['resource_mode']).fillna('/home')).astype(int)
        success_mean = users.map(stats['success_mean']).fillna(0.95)
        df['success_rate_deviation'] = (df['success'] - success_mean).abs()

        return df

    def encode_categoricals(self, df, fit=True):
        """One-hot encode categorical features."""
        df = df.copy()

        if fit or self.categorical_columns is None:
            self.categorical_columns = ['country', 'device', 'resource']

        df_encoded = pd.get_dummies(df, columns=self.categorical_columns, prefix=self.categorical_columns)

        if fit:
            # Always include every known category, even ones absent from the (normal-only)
            # training data. Otherwise e.g. resource_/admin is never a feature and access
            # to /admin is silently dropped at inference time.
            for col, values in KNOWN_CATEGORIES.items():
                for value in values:
                    name = f'{col}_{value}'
                    if name not in df_encoded.columns:
                        df_encoded[name] = 0

        if not fit and self.expected_columns is not None:
            # Drop one-hot columns never seen in training, add the missing ones as 0
            metadata = {'user_id', 'timestamp', 'anomaly_label'}
            extra_cols = [c for c in df_encoded.columns
                          if c not in self.expected_columns and c not in metadata]
            df_encoded = df_encoded.drop(columns=extra_cols)
            for col in self.expected_columns:
                if col not in df_encoded.columns:
                    df_encoded[col] = 0

        return df_encoded

    def normalize(self, X, fit=True):
        """Normalize numerical features using MinMaxScaler."""
        if fit:
            X_scaled = self.scaler.fit_transform(X)
        else:
            X_scaled = self.scaler.transform(X)
        return X_scaled

    def prepare_for_training(self, df, fit=True):
        """
        Complete preprocessing pipeline: raw logs -> feature matrix.

        Args:
            df: Raw log DataFrame
            fit: If True, fit transformers (training). If False, only transform (inference).

        Returns:
            X_features: Feature matrix (numpy array)
            y_labels: Labels (anomaly_label column) if present, else None
        """
        print(f"Preprocessing {len(df)} logs...")

        # Ensure timestamp is datetime
        if 'timestamp' in df.columns and not pd.api.types.is_datetime64_any_dtype(df['timestamp']):
            df = df.copy()
            df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')

        # Step 1: Temporal features
        df = self.engineer_temporal_features(df)

        # Step 2: Behavioral features (vectorized) — NOTE: this sorts by (user_id, timestamp)
        df = self.engineer_behavioral_features(df)

        # Extract labels AFTER sort so they align with the feature matrix
        y_labels = df['anomaly_label'].values if 'anomaly_label' in df.columns else None

        # Step 3: Compute user baselines (if fitting)
        if fit:
            self.compute_user_baselines(df)

        # Step 4: Add user deviation features
        df = self.add_user_deviation_features(df)

        # Step 5: One-hot encode categoricals
        df_encoded = self.encode_categoricals(df, fit=fit)

        # Step 6: Select feature columns (exclude metadata)
        exclude_cols = ['user_id', 'timestamp', 'anomaly_label']
        feature_cols = [col for col in df_encoded.columns if col not in exclude_cols]

        if fit:
            self.expected_columns = feature_cols
            self.feature_names = feature_cols

        # Ensure column order matches training
        if not fit and self.expected_columns is not None:
            feature_cols = self.expected_columns

        X_features = df_encoded[feature_cols].astype(float).values

        # Step 7: Normalize
        X_normalized = self.normalize(X_features, fit=fit)

        print(f"Feature matrix shape: {X_normalized.shape}")
        if fit:
            print(f"Number of features: {len(self.feature_names)}")
            print(f"Feature names: {', '.join(self.feature_names[:10])}...")

        return X_normalized, y_labels

    def save(self, path='models/pipeline.pkl'):
        """Save pipeline artifacts."""
        artifacts = {
            'scaler': self.scaler,
            'user_stats': self.user_stats,
            'feature_names': self.feature_names,
            'expected_columns': self.expected_columns,
            'categorical_columns': self.categorical_columns
        }
        os.makedirs(os.path.dirname(path), exist_ok=True)
        joblib.dump(artifacts, path)
        print(f"Pipeline artifacts saved to {path}")

    @staticmethod
    def load(path='models/pipeline.pkl'):
        """Load pipeline artifacts."""
        artifacts = joblib.load(path)
        pipeline = DataPipeline()
        pipeline.scaler = artifacts['scaler']
        pipeline.user_stats = artifacts['user_stats']
        pipeline.feature_names = artifacts['feature_names']
        pipeline.expected_columns = artifacts.get('expected_columns', artifacts.get('feature_names'))
        pipeline.categorical_columns = artifacts['categorical_columns']
        print(f"Pipeline artifacts loaded from {path}")
        return pipeline

    @staticmethod
    def load_cert(source, n_subset=None, labels_path=None, inject_anomalies=False, anomaly_rate=0.10):
        """
        Load and map CERT Insider Threat logon.csv to Access Sentinel schema.

        CERT logon.csv columns: id, date, user, pc, activity
        Mapped to: user_id, timestamp, device, success, country, resource, anomaly_label

        Args:
            source: Path to a CERT CSV file, or an already-loaded DataFrame
            n_subset: Optional row limit (None = load all)
            labels_path: Optional path to insider labels file
            inject_anomalies: If True, inject synthetic anomalies for evaluation
            anomaly_rate: Percentage of anomalies to inject (default 0.10 = 10%)
        """
        if isinstance(source, pd.DataFrame):
            df = source.head(n_subset) if n_subset else source
        else:
            print(f"Loading CERT data from {source}...")
            df = pd.read_csv(source, nrows=n_subset)

        # Check if file already has anomaly_label column (pre-labeled eval dataset)
        has_labels = 'anomaly_label' in df.columns

        mapped = pd.DataFrame()
        mapped['user_id'] = df['user'].astype(str)
        mapped['timestamp'] = pd.to_datetime(df['date'], errors='coerce')

        # Map PC to device type deterministically
        mapped['device'] = df['pc'].map(map_cert_device)

        # Map activity to success (Logon=1, else=0)
        mapped['success'] = df['activity'].apply(
            lambda x: 1 if str(x).lower() in ('logon', 'login', 'success') else 0
        )

        # Country: use the column if the file has one (eval files with injected
        # geographic anomalies), otherwise simulate it deterministically per user
        if 'country' in df.columns:
            mapped['country'] = df['country'].astype(str).values
        else:
            mapped['country'] = mapped['user_id'].map(map_cert_country)

        mapped['resource'] = '/login'

        # If pre-labeled evaluation dataset, use existing labels
        if has_labels:
            mapped['anomaly_label'] = df['anomaly_label'].values
            mapped = mapped.sort_values('timestamp', kind='mergesort').reset_index(drop=True)
            print(f"Loaded {len(mapped)} CERT events (Anomalies: {mapped['anomaly_label'].sum()} from pre-labeled file)")
            return mapped

        # Otherwise, initialize with 0 and optionally inject/label
        mapped['anomaly_label'] = 0

        # If labels file provided, mark insider threat events
        if labels_path and os.path.exists(labels_path):
            try:
                insiders = pd.read_csv(labels_path)
                if 'user' in insiders.columns:
                    insider_users = set(insiders['user'].astype(str).unique())
                    mapped.loc[mapped['user_id'].isin(insider_users), 'anomaly_label'] = 1
                    print(f"Marked {mapped['anomaly_label'].sum()} events from {len(insider_users)} insider users")
            except Exception as e:
                print(f"Warning: Could not load labels from {labels_path}: {e}")

        # Inject synthetic anomalies for evaluation (if requested and not pre-labeled)
        if inject_anomalies and anomaly_rate > 0:
            random.seed(42)

            n_anomalies = int(len(mapped) * anomaly_rate)
            anomaly_indices = random.sample(range(len(mapped)), n_anomalies)

            for idx in anomaly_indices:
                # Multi-dimensional anomaly: unusual hour + suspicious country + failed login
                mapped.at[idx, 'anomaly_label'] = 1

                # Unusual hour (2-5 AM)
                unusual_hour = random.choice([2, 3, 4, 5])
                current_time = mapped.at[idx, 'timestamp']
                mapped.at[idx, 'timestamp'] = current_time.replace(hour=unusual_hour)

                # Suspicious country (Russia or China)
                mapped.at[idx, 'country'] = random.choice(['Russia', 'China'])

                # 70% failed login
                if random.random() < 0.7:
                    mapped.at[idx, 'success'] = 0

            print(f"Injected {n_anomalies} synthetic anomalies ({anomaly_rate*100:.1f}%)")

        mapped = mapped.sort_values('timestamp', kind='mergesort').reset_index(drop=True)
        print(f"Loaded {len(mapped)} CERT events (Anomalies: {mapped['anomaly_label'].sum()})")
        return mapped


def main():
    """Smoke-test the data pipeline on the synthetic datasets (does not touch models/)."""
    import tempfile

    data_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data')
    pipeline = DataPipeline()
    df = pipeline.load_logs(os.path.join(data_dir, 'normal.csv'))
    X_train, y_train = pipeline.prepare_for_training(df, fit=True)

    print("\n" + "=" * 50)
    print("PREPROCESSING SUMMARY")
    print("=" * 50)
    print(f"Input logs: {len(df)}")
    print(f"Feature matrix shape: {X_train.shape}")
    print(f"Feature names: {pipeline.feature_names}")
    print(f"Feature range: [{X_train.min():.4f}, {X_train.max():.4f}], mean {X_train.mean():.4f}")

    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, 'pipeline.pkl')
        pipeline.save(path)
        loaded = DataPipeline.load(path)

    df_test = loaded.load_logs(os.path.join(data_dir, 'poisoned_5.csv'))
    X_test, y_test = loaded.prepare_for_training(df_test, fit=False)
    print(f"Test feature matrix shape: {X_test.shape}")
    print(f"Anomalies in test set: {y_test.sum()}")


if __name__ == '__main__':
    main()
