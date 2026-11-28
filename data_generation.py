"""
Data Generation Module for Access Sentinel
Generates synthetic IAM access logs with realistic user behavior patterns and anomalies.
"""

import os
import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import random

# Set random seeds for reproducibility
random.seed(42)
np.random.seed(42)

# Constants
N_USERS = 100
N_SAMPLES_PER_FILE = 5000
START_DATE = datetime(2024, 1, 1)
END_DATE = datetime(2024, 1, 31)

# Feature distributions
COUNTRIES = ['USA', 'India', 'UK', 'Germany', 'China', 'Russia', 'Brazil', 'Australia']
DEVICES = ['Windows', 'Mac', 'Linux', 'Mobile']
RESOURCES = ['/home', '/api', '/reports', '/admin', '/billing']


def generate_user_profiles(n_users=100):
    """Generate consistent behavior profiles for users."""
    profiles = {}

    n_office = int(n_users * 0.4)
    n_engineers = int(n_users * 0.3)
    n_executives = int(n_users * 0.15)
    n_remote = n_users - n_office - n_engineers - n_executives

    user_idx = 0

    # Office workers: 9-5, USA, Windows, /home
    for _ in range(n_office):
        profiles[f'user_{user_idx:03d}'] = {
            'type': 'office',
            'hours': list(range(9, 18)),
            'countries': ['USA'] * 9 + ['India'],
            'devices': ['Windows'] * 8 + ['Mobile', 'Mobile'],
            'resources': ['/home'] * 6 + ['/api'] * 3 + ['/reports'],
            'success_rate': 0.96
        }
        user_idx += 1

    # Engineers: 8-8, Mac/Linux, /api
    for _ in range(n_engineers):
        profiles[f'user_{user_idx:03d}'] = {
            'type': 'engineer',
            'hours': list(range(8, 21)),
            'countries': ['USA'] * 7 + ['India'] * 2 + ['UK'],
            'devices': ['Mac'] * 5 + ['Linux'] * 4 + ['Windows'],
            'resources': ['/api'] * 5 + ['/home'] * 3 + ['/reports'] * 2,
            'success_rate': 0.97
        }
        user_idx += 1

    # Executives: sporadic, mobile, /reports
    for _ in range(n_executives):
        profiles[f'user_{user_idx:03d}'] = {
            'type': 'executive',
            'hours': [7, 8, 9, 10, 14, 15, 16, 17, 18, 19, 20],
            'countries': ['USA'] * 6 + ['UK'] * 2 + ['Germany', 'China'],
            'devices': ['Mobile'] * 5 + ['Windows'] * 4 + ['Mac'],
            'resources': ['/reports'] * 5 + ['/home'] * 3 + ['/billing'] * 2,
            'success_rate': 0.94
        }
        user_idx += 1

    # Remote workers: varied hours, diverse countries
    for _ in range(n_remote):
        remote_country = random.choice(['India', 'Brazil', 'UK', 'Germany', 'Australia'])
        profiles[f'user_{user_idx:03d}'] = {
            'type': 'remote',
            'hours': list(range(6, 23)),
            'countries': [remote_country] * 7 + ['USA'] * 2 + [random.choice(COUNTRIES)],
            'devices': random.choices(['Windows', 'Mac', 'Linux'], weights=[5, 3, 2], k=10),
            'resources': ['/home'] * 4 + ['/api'] * 4 + ['/reports'] * 2,
            'success_rate': 0.95
        }
        user_idx += 1

    return profiles


def generate_normal_logs(profiles, n_samples=5000):
    """Generate normal IAM access logs based on user profiles."""
    logs = []
    users = list(profiles.keys())

    for _ in range(n_samples):
        user_id = random.choice(users)
        profile = profiles[user_id]

        hour = random.choice(profile['hours'])
        if random.random() < 0.1:
            hour = max(0, min(23, hour + random.choice([-2, -1, 1, 2])))

        day_offset = random.randint(0, (END_DATE - START_DATE).days)
        timestamp = START_DATE + timedelta(days=day_offset, hours=hour,
                                          minutes=random.randint(0, 59))

        country = random.choice(profile['countries'])
        device = random.choice(profile['devices'])
        resource = random.choice(profile['resources'])
        success = 1 if random.random() < profile['success_rate'] else 0

        logs.append({
            'user_id': user_id,
            'timestamp': timestamp,
            'country': country,
            'success': success,
            'device': device,
            'resource': resource,
            'anomaly_label': 0
        })

    df = pd.DataFrame(logs)
    df = df.sort_values('timestamp', kind='mergesort').reset_index(drop=True)
    return df


def inject_anomalies(df, profiles, rate=0.05):
    """
    Inject strongly multi-dimensional anomalies into the dataset.
    Every anomaly has 4-5 unusual characteristics for clear separation from normal.
    """
    df_copy = df.copy()
    n_anomalies = int(len(df) * rate)
    anomaly_indices = random.sample(range(len(df)), n_anomalies)

    for idx in anomaly_indices:
        row = df_copy.loc[idx]
        user_id = row['user_id']
        profile = profiles[user_id]

        df_copy.at[idx, 'anomaly_label'] = 1

        # ALWAYS apply temporal anomaly: unusual hour (2-5 AM)
        unusual_hour = random.choice([2, 3, 4, 5, 0, 1])
        new_timestamp = row['timestamp'].replace(hour=unusual_hour)
        df_copy.at[idx, 'timestamp'] = new_timestamp

        # ALWAYS apply geographic anomaly: suspicious country
        typical_country = profile['countries'][0]
        suspicious = [c for c in ['Russia', 'China', 'Brazil'] if c != typical_country]
        df_copy.at[idx, 'country'] = random.choice(suspicious)

        # ALWAYS apply device anomaly: unusual device
        typical_device = profile['devices'][0]
        df_copy.at[idx, 'device'] = random.choice([d for d in DEVICES if d != typical_device])

        # 80% chance: privilege escalation
        if random.random() < 0.8:
            df_copy.at[idx, 'resource'] = random.choice(['/admin', '/billing'])

        # 70% chance: failed login
        if random.random() < 0.7:
            df_copy.at[idx, 'success'] = 0

    return df_copy


def inject_serial_killer_anomalies(df, profiles, n_serial=3):
    """
    Inject "serial killer" multi-dimensional burst anomalies.
    These simulate a compromised account with rapid bursts of suspicious activity:
    burst logins + country jump + failure spike + privilege escalation.
    Hard to detect with single features alone; requires behavioral features.
    """
    # Prefer office/engineer users with narrow baselines
    narrow_users = [uid for uid, p in profiles.items() if p['type'] in ('office', 'engineer')]
    selected_users = random.sample(narrow_users, min(n_serial, len(narrow_users)))

    burst_events = []
    for user_id in selected_users:
        profile = profiles[user_id]
        typical_country = profile['countries'][0]
        typical_device = profile['devices'][0]

        # Pick a random base time in the dataset range (2-5 AM for maximum anomaly signal)
        base_day = random.randint(5, 25)  # Mid-month
        base_hour = random.choice([2, 3, 4])
        base_time = START_DATE + timedelta(days=base_day, hours=base_hour)

        # Generate burst of 8-12 events within 30 minutes
        n_burst = random.randint(8, 12)
        attack_country = random.choice([c for c in ['Russia', 'China'] if c != typical_country])
        attack_device = random.choice([d for d in DEVICES if d != typical_device])

        for i in range(n_burst):
            event_time = base_time + timedelta(minutes=random.randint(0, 30),
                                               seconds=random.randint(0, 59))
            # 60-70% failure rate
            success = 0 if random.random() < 0.65 else 1
            # Privilege escalation targets
            resource = random.choice(['/admin', '/admin', '/billing', '/api'])

            burst_events.append({
                'user_id': user_id,
                'timestamp': event_time,
                'country': attack_country,
                'success': success,
                'device': attack_device,
                'resource': resource,
                'anomaly_label': 1
            })

    if burst_events:
        burst_df = pd.DataFrame(burst_events)
        df = pd.concat([df, burst_df], ignore_index=True)
        df = df.sort_values('timestamp', kind='mergesort').reset_index(drop=True)
        print(f"  Injected {len(burst_events)} serial killer events for {len(selected_users)} users")

    return df


def main():
    """Generate all datasets: normal, poisoned_5, poisoned_10."""
    data_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data')
    os.makedirs(data_dir, exist_ok=True)

    print("Generating user profiles...")
    profiles = generate_user_profiles(N_USERS)
    print(f"Created {len(profiles)} user profiles")

    types = [p['type'] for p in profiles.values()]
    for user_type in set(types):
        count = types.count(user_type)
        print(f"  - {user_type}: {count} users")

    # Generate normal dataset
    print(f"\nGenerating normal dataset ({N_SAMPLES_PER_FILE} logs)...")
    df_normal = generate_normal_logs(profiles, N_SAMPLES_PER_FILE)
    print(f"Generated {len(df_normal)} normal logs")
    print(f"  - Anomaly rate: {df_normal['anomaly_label'].sum() / len(df_normal) * 100:.2f}% (expected 0%)")

    df_normal.to_csv(os.path.join(data_dir, 'normal.csv'), index=False)
    print(f"Saved to data/normal.csv")

    # Generate poisoned dataset with 5% anomalies + serial killer
    print(f"\nGenerating poisoned dataset (5% anomalies + serial killer)...")
    df_poisoned_5 = inject_anomalies(df_normal.copy(), profiles, rate=0.05)
    df_poisoned_5 = inject_serial_killer_anomalies(df_poisoned_5, profiles, n_serial=3)
    print(f"Generated {len(df_poisoned_5)} logs")
    print(f"  - Anomaly rate: {df_poisoned_5['anomaly_label'].sum() / len(df_poisoned_5) * 100:.2f}%")
    print(f"  - Total anomalies: {df_poisoned_5['anomaly_label'].sum()}")

    df_poisoned_5.to_csv(os.path.join(data_dir, 'poisoned_5.csv'), index=False)
    print(f"Saved to data/poisoned_5.csv")

    # Generate poisoned dataset with 10% anomalies + serial killer
    print(f"\nGenerating poisoned dataset (10% anomalies + serial killer)...")
    df_poisoned_10 = inject_anomalies(df_normal.copy(), profiles, rate=0.10)
    df_poisoned_10 = inject_serial_killer_anomalies(df_poisoned_10, profiles, n_serial=3)
    print(f"Generated {len(df_poisoned_10)} logs")
    print(f"  - Anomaly rate: {df_poisoned_10['anomaly_label'].sum() / len(df_poisoned_10) * 100:.2f}%")
    print(f"  - Total anomalies: {df_poisoned_10['anomaly_label'].sum()}")

    df_poisoned_10.to_csv(os.path.join(data_dir, 'poisoned_10.csv'), index=False)
    print(f"Saved to data/poisoned_10.csv")

    # Summary
    print("\n" + "=" * 50)
    print("DATA GENERATION COMPLETE")
    print("=" * 50)
    print(f"Total files created: 3")
    print(f"  - normal.csv: {len(df_normal)} logs (0% anomalies)")
    print(f"  - poisoned_5.csv: {len(df_poisoned_5)} logs ({df_poisoned_5['anomaly_label'].sum()} anomalies)")
    print(f"  - poisoned_10.csv: {len(df_poisoned_10)} logs ({df_poisoned_10['anomaly_label'].sum()} anomalies)")

    print("\nSample from normal.csv:")
    print(df_normal.head(3).to_string(index=False))

    print("\nSample anomalies from poisoned_10.csv:")
    print(df_poisoned_10[df_poisoned_10['anomaly_label'] == 1].head(3).to_string(index=False))


if __name__ == '__main__':
    main()
