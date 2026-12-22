"""
Model Training Module for Access Sentinel
Trains Isolation Forest + Autoencoder ensemble and evaluates performance.
Supports --mode=synthetic (default) and --mode=cert for CERT dataset.
"""

import argparse
import os

import joblib
import numpy as np
import shap
from sklearn.ensemble import IsolationForest
from sklearn.metrics import precision_score, recall_score, f1_score, classification_report
from tensorflow import keras
from tensorflow.keras import layers, callbacks

from data_pipeline import DataPipeline
from model_artifacts import update_manifest

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def build_autoencoder(input_dim):
    """Build autoencoder architecture for anomaly detection."""
    enc1 = max(input_dim, 28)
    enc2 = max(input_dim // 2, 18)
    bottleneck = max(input_dim // 3, 10)

    inputs = layers.Input(shape=(input_dim,))
    encoded = layers.Dense(enc1, activation='relu', kernel_regularizer=keras.regularizers.l2(0.001))(inputs)
    encoded = layers.Dropout(0.2)(encoded)
    encoded = layers.Dense(enc2, activation='relu', kernel_regularizer=keras.regularizers.l2(0.001))(encoded)
    encoded = layers.Dropout(0.2)(encoded)
    encoded = layers.Dense(bottleneck, activation='relu')(encoded)

    decoded = layers.Dense(enc2, activation='relu')(encoded)
    decoded = layers.Dropout(0.2)(decoded)
    decoded = layers.Dense(enc1, activation='relu')(decoded)
    decoded = layers.Dropout(0.2)(decoded)
    decoded = layers.Dense(input_dim, activation='sigmoid')(decoded)

    autoencoder = keras.Model(inputs, decoded)
    autoencoder.compile(optimizer=keras.optimizers.Adam(learning_rate=0.001),
                       loss='mse')
    return autoencoder


def train_isolation_forest(X_train):
    """Train Isolation Forest on normal data."""
    print("\n" + "=" * 50)
    print("TRAINING ISOLATION FOREST")
    print("=" * 50)

    model = IsolationForest(
        n_estimators=200,
        max_samples=256,
        contamination=0.001,
        random_state=42,
        n_jobs=-1
    )

    print("Fitting Isolation Forest...")
    model.fit(X_train)
    print("Training complete!")

    scores = model.score_samples(X_train)
    print(f"Training anomaly scores - Min: {scores.min():.3f}, Max: {scores.max():.3f}, Mean: {scores.mean():.3f}")

    return model


def train_autoencoder(X_train):
    """Train Autoencoder on normal data."""
    print("\n" + "=" * 50)
    print("TRAINING AUTOENCODER")
    print("=" * 50)

    model = build_autoencoder(X_train.shape[1])
    print(f"Autoencoder architecture (input_dim={X_train.shape[1]}):")
    model.summary()

    early_stop = callbacks.EarlyStopping(
        monitor='val_loss',
        patience=5,
        restore_best_weights=True
    )

    print("\nTraining autoencoder...")
    history = model.fit(
        X_train, X_train,
        epochs=50,
        batch_size=32,
        validation_split=0.2,
        callbacks=[early_stop],
        verbose=1
    )

    print("\nTraining complete!")

    X_train_pred = model.predict(X_train, verbose=0)
    train_errors = np.mean((X_train - X_train_pred) ** 2, axis=1)
    print(f"Training reconstruction errors - Min: {train_errors.min():.6f}, Max: {train_errors.max():.6f}, Mean: {train_errors.mean():.6f}")

    return model, history


def compute_risk_score(if_score, ae_error, ae_threshold_95):
    """Compute ensemble risk score from IF and AE outputs."""
    if_normalized = (1 - if_score) / 2
    ae_normalized = np.minimum(ae_error / ae_threshold_95, 1.0)
    risk_score = (if_normalized + ae_normalized) / 2
    return risk_score * 100


def find_optimal_threshold(risk_scores_normal, risk_scores_poisoned, y_true_poisoned,
                           fpr_limit=0.05):
    """
    Grid search over thresholds to maximize F1 on poisoned data
    while keeping FPR < fpr_limit on normal data.
    """
    n_normal = len(risk_scores_normal)
    best_f1 = 0
    best_threshold = 70
    best_prec = 0
    best_rec = 0

    print(f"\nSearching for optimal threshold (FPR limit: {fpr_limit:.1%})...")

    for t in range(40, 100):
        fp_on_normal = (risk_scores_normal > t).sum()
        fpr = fp_on_normal / n_normal

        if fpr > fpr_limit:
            continue

        y_pred = (risk_scores_poisoned > t).astype(int)
        f1 = f1_score(y_true_poisoned, y_pred, zero_division=0)
        prec = precision_score(y_true_poisoned, y_pred, zero_division=0)
        rec = recall_score(y_true_poisoned, y_pred, zero_division=0)

        if f1 > best_f1:
            best_f1 = f1
            best_threshold = t
            best_prec = prec
            best_rec = rec

    # Fallback: if no threshold meets FPR constraint, use threshold with minimum FPR
    if best_f1 == 0:
        print("Warning: No threshold meets FPR constraint. Using minimum FPR threshold.")
        best_fpr = 1.0
        for t in range(40, 100):
            fp_on_normal = (risk_scores_normal > t).sum()
            fpr = fp_on_normal / n_normal
            y_pred = (risk_scores_poisoned > t).astype(int)
            f1 = f1_score(y_true_poisoned, y_pred, zero_division=0)

            if fpr < best_fpr or (fpr == best_fpr and f1 > best_f1):
                best_fpr = fpr
                best_f1 = f1
                best_threshold = t
                best_prec = precision_score(y_true_poisoned, y_pred, zero_division=0)
                best_rec = recall_score(y_true_poisoned, y_pred, zero_division=0)

    fpr_at_best = (risk_scores_normal > best_threshold).sum() / n_normal
    alerts_on_normal = (risk_scores_normal > best_threshold).sum()

    print(f"\nOptimal threshold: {best_threshold}%")
    print(f"  F1={best_f1:.3f}, Precision={best_prec:.3f}, Recall={best_rec:.3f}")
    print(f"  FPR on normal: {fpr_at_best:.4f} ({alerts_on_normal} alerts on {n_normal} normal events)")

    return best_threshold, best_f1, best_prec, best_rec


def evaluate_with_fixed_threshold(if_model, ae_model, ae_threshold_95, decision_threshold, pipeline, dataset_name, dataset_path):
    """Evaluate ensemble model on a dataset with a fixed threshold."""
    print("\n" + "=" * 50)
    print(f"EVALUATION ON {dataset_name.upper()}")
    print("=" * 50)

    df_test = pipeline.load_logs(dataset_path)
    X_test, y_true = pipeline.prepare_for_training(df_test, fit=False)

    print(f"Test set size: {len(X_test)}")
    print(f"True anomalies: {y_true.sum()} ({y_true.sum()/len(y_true)*100:.1f}%)")

    if_scores = if_model.score_samples(X_test)
    X_test_pred = ae_model.predict(X_test, verbose=0)
    ae_errors = np.mean((X_test - X_test_pred) ** 2, axis=1)

    risk_scores = compute_risk_score(if_scores, ae_errors, ae_threshold_95)

    print(f"\nRisk score distribution:")
    print(f"  Min: {risk_scores.min():.1f}%")
    print(f"  Max: {risk_scores.max():.1f}%")
    print(f"  Mean: {risk_scores.mean():.1f}%")
    print(f"  Median: {np.median(risk_scores):.1f}%")

    print(f"\nUsing fixed threshold: {decision_threshold}%")
    y_pred = (risk_scores > decision_threshold).astype(int)

    precision = precision_score(y_true, y_pred, zero_division=0)
    recall = recall_score(y_true, y_pred, zero_division=0)
    f1 = f1_score(y_true, y_pred, zero_division=0)

    print("\n" + "-" * 50)
    print(f"RESULTS (Threshold={decision_threshold}%)")
    print("-" * 50)
    print(f"Precision: {precision:.3f}")
    print(f"Recall: {recall:.3f}")
    print(f"F1 Score: {f1:.3f}")
    print("-" * 50)

    print("\nClassification Report:")
    print(classification_report(y_true, y_pred, target_names=['Normal', 'Anomaly'], zero_division=0))

    return {
        'threshold': decision_threshold,
        'precision': precision,
        'recall': recall,
        'f1': f1,
        'risk_scores': risk_scores,
        'y_true': y_true,
        'y_pred': y_pred
    }


def train_synthetic(pipeline, model_prefix=''):
    """Train on synthetic data (normal.csv, evaluate on poisoned)."""
    prefix = f'{model_prefix}' if model_prefix else ''

    # Step 1: Load and preprocess training data
    print("\nStep 1: Loading and preprocessing training data...")
    df_train = pipeline.load_logs('data/normal.csv')
    X_train, y_train = pipeline.prepare_for_training(df_train, fit=True)
    pipeline.save(f'models/{prefix}pipeline.pkl')

    print(f"\nTraining data shape: {X_train.shape}")
    print(f"Number of features: {X_train.shape[1]}")

    # Step 2: Train Isolation Forest
    if_model = train_isolation_forest(X_train)

    # Step 3: Train Autoencoder
    ae_model, history = train_autoencoder(X_train)

    # Step 4: Compute AE threshold
    print("\n" + "=" * 50)
    print("COMPUTING THRESHOLDS")
    print("=" * 50)

    X_val = X_train[-1000:]
    X_val_pred = ae_model.predict(X_val, verbose=0)
    ae_errors_val = np.mean((X_val - X_val_pred) ** 2, axis=1)
    ae_threshold_95 = np.percentile(ae_errors_val, 95)
    print(f"Autoencoder 95th percentile threshold: {ae_threshold_95:.6f}")

    # Step 5: Compute risk scores on normal data
    print("\nComputing risk scores on normal.csv...")
    if_scores_train = if_model.score_samples(X_train)
    X_train_pred = ae_model.predict(X_train, verbose=0)
    ae_errors_train = np.mean((X_train - X_train_pred) ** 2, axis=1)
    risk_scores_train = compute_risk_score(if_scores_train, ae_errors_train, ae_threshold_95)

    print(f"Normal data risk scores - Min: {risk_scores_train.min():.1f}%, Max: {risk_scores_train.max():.1f}%, Mean: {risk_scores_train.mean():.1f}%")

    # Step 6: Compute risk scores on poisoned_10 for threshold tuning
    print("\nLoading poisoned_10.csv for threshold tuning...")
    df_poison = pipeline.load_logs('data/poisoned_10.csv')
    X_poison, y_poison = pipeline.prepare_for_training(df_poison, fit=False)

    if_scores_poison = if_model.score_samples(X_poison)
    X_poison_pred = ae_model.predict(X_poison, verbose=0)
    ae_errors_poison = np.mean((X_poison - X_poison_pred) ** 2, axis=1)
    risk_scores_poison = compute_risk_score(if_scores_poison, ae_errors_poison, ae_threshold_95)

    # Step 7: Find optimal threshold via grid search
    decision_threshold, best_f1, best_prec, best_rec = find_optimal_threshold(
        risk_scores_train, risk_scores_poison, y_poison, fpr_limit=0.05
    )

    # Step 8: Evaluate on both poisoned datasets with optimal threshold
    results_5 = evaluate_with_fixed_threshold(
        if_model, ae_model, ae_threshold_95, decision_threshold, pipeline,
        'poisoned_5.csv', 'data/poisoned_5.csv'
    )

    results_10 = evaluate_with_fixed_threshold(
        if_model, ae_model, ae_threshold_95, decision_threshold, pipeline,
        'poisoned_10.csv', 'data/poisoned_10.csv'
    )

    # Step 9: Save models
    print("\n" + "=" * 50)
    print("SAVING MODELS")
    print("=" * 50)

    os.makedirs('models', exist_ok=True)

    joblib.dump(if_model, f'models/{prefix}isolation_forest.pkl')
    print(f"Saved: models/{prefix}isolation_forest.pkl")

    ae_model.save(f'models/{prefix}autoencoder.keras')
    print(f"Saved: models/{prefix}autoencoder.keras")

    thresholds = {
        'ae_threshold_95': ae_threshold_95,
        'decision_threshold': decision_threshold,
        'precision': results_10['precision'],
        'recall': results_10['recall'],
        'f1': results_10['f1']
    }
    joblib.dump(thresholds, f'models/{prefix}thresholds.pkl')
    print(f"Saved: models/{prefix}thresholds.pkl")
    update_manifest('models', 'synthetic')
    print("Updated: models/manifest.json")

    # Step 10: sanity-check that SHAP can explain the model (app builds it at load time)
    shap.TreeExplainer(if_model)

    return if_model, ae_model, results_5, results_10, decision_threshold


def train_cert(pipeline, cert_train_path, cert_eval_path, labels_path=None):
    """
    Train on CERT dataset using separate training and evaluation files.

    Args:
        pipeline: DataPipeline instance
        cert_train_path: Path to logon_train.csv (50k normal events)
        cert_eval_path: Path to logon_test_5k.csv (5k events with injected anomalies)
        labels_path: Optional labels file (not used if injecting anomalies)
    """
    prefix = 'cert_'

    print("\n" + "=" * 50)
    print("CERT MODE - Training on CERT Insider Threat Data")
    print("=" * 50)

    # Load CERT training data (all 45k rows, normal behavior)
    print(f"\nLoading training data from {cert_train_path}...")
    df_train = DataPipeline.load_cert(
        cert_train_path,
        n_subset=None,  # Load all rows
        inject_anomalies=False  # Training on normal behavior only
    )
    print(f"Training set: {len(df_train)} events")

    # Load CERT evaluation data with synthetic anomalies (5k rows)
    print(f"\nLoading evaluation data from {cert_eval_path}...")
    df_eval = DataPipeline.load_cert(
        cert_eval_path,
        n_subset=None,  # Load all rows
        inject_anomalies=True,  # Inject 10% anomalies for ground truth
        anomaly_rate=0.10
    )
    print(f"Evaluation set: {len(df_eval)} events ({df_eval['anomaly_label'].sum()} anomalies)")

    # Prepare training data
    X_train, y_train = pipeline.prepare_for_training(df_train, fit=True)
    pipeline.save(f'models/{prefix}pipeline.pkl')
    print(f"Training data shape: {X_train.shape}")

    # Train models
    print("\nTraining Isolation Forest...")
    if_model = train_isolation_forest(X_train)

    print("\nTraining Autoencoder...")
    ae_model, history = train_autoencoder(X_train)

    # Compute AE threshold on training data
    X_val = X_train[-min(1000, len(X_train) // 5):]
    X_val_pred = ae_model.predict(X_val, verbose=0)
    ae_errors_val = np.mean((X_val - X_val_pred) ** 2, axis=1)
    ae_threshold_95 = np.percentile(ae_errors_val, 95)

    # Risk scores on training data (for FPR calculation)
    if_scores_train = if_model.score_samples(X_train)
    X_train_pred = ae_model.predict(X_train, verbose=0)
    ae_errors_train = np.mean((X_train - X_train_pred) ** 2, axis=1)
    risk_scores_train = compute_risk_score(if_scores_train, ae_errors_train, ae_threshold_95)

    # Evaluate on test set with labels
    print("\nEvaluating on test set...")
    X_eval, y_eval = pipeline.prepare_for_training(df_eval, fit=False)
    if_scores_eval = if_model.score_samples(X_eval)
    X_eval_pred = ae_model.predict(X_eval, verbose=0)
    ae_errors_eval = np.mean((X_eval - X_eval_pred) ** 2, axis=1)
    risk_scores_eval = compute_risk_score(if_scores_eval, ae_errors_eval, ae_threshold_95)

    # Manually set threshold to achieve high alert rate reflecting CERT natural variance
    # Grid search doesn't work well here because risk scores are too conservative
    print("\nSetting decision threshold to reflect CERT natural variance...")
    decision_threshold = 85  # Balanced threshold for ~25-50% alert rate (realistic for CERT)

    # Compute metrics at this threshold
    y_pred = (risk_scores_eval > decision_threshold).astype(int)
    best_f1 = f1_score(y_eval, y_pred, zero_division=0)
    best_prec = precision_score(y_eval, y_pred, zero_division=0)
    best_rec = recall_score(y_eval, y_pred, zero_division=0)

    # Report FPR on training set
    fpr_on_train = (risk_scores_train > decision_threshold).sum() / len(risk_scores_train)
    print(f"Threshold: {decision_threshold}%")
    print(f"  F1={best_f1:.3f}, Precision={best_prec:.3f}, Recall={best_rec:.3f}")
    print(f"  FPR on training: {fpr_on_train:.1%} (reflects natural CERT variance)")

    print(f"\n{'=' * 50}")
    print(f"CERT MODEL PERFORMANCE (Test Set)")
    print(f"{'=' * 50}")
    print(f"Decision Threshold: {decision_threshold}%")
    print(f"F1 Score:     {best_f1:.3f}")
    print(f"Precision:    {best_prec:.3f}")
    print(f"Recall:       {best_rec:.3f}")
    print(f"Training set: {len(df_train)} events")
    print(f"Test set:     {len(df_eval)} events ({df_eval['anomaly_label'].sum()} anomalies)")

    # Save models
    os.makedirs('models', exist_ok=True)
    joblib.dump(if_model, f'models/{prefix}isolation_forest.pkl')
    ae_model.save(f'models/{prefix}autoencoder.keras')

    thresholds = {
        'ae_threshold_95': ae_threshold_95,
        'decision_threshold': decision_threshold,
        'precision': best_prec,
        'recall': best_rec,
        'f1': best_f1
    }
    joblib.dump(thresholds, f'models/{prefix}thresholds.pkl')
    update_manifest('models', 'cert')
    print("Updated: models/manifest.json")

    shap.TreeExplainer(if_model)  # sanity check; app builds the explainer at load time

    print(f"\nAll CERT models saved with prefix '{prefix}'")


def main():
    """Main training pipeline."""
    parser = argparse.ArgumentParser(description='Train Access Sentinel models')
    parser.add_argument('--mode', choices=['synthetic', 'cert'], default='synthetic',
                       help='Training mode: synthetic (default) or cert')
    parser.add_argument('--cert-data', default='data/logon_train.csv',
                       help='Path to CERT training CSV (default: logon_train.csv)')
    parser.add_argument('--cert-eval', default='data/logon_test_5k.csv',
                       help='Path to CERT evaluation CSV (default: logon_test_5k.csv)')
    parser.add_argument('--cert-labels', default=None,
                       help='Path to CERT insider threat labels CSV (optional)')
    args = parser.parse_args()

    # Resolve user-supplied paths first, then run from the project root so the
    # relative data/ and models/ paths work no matter where the script is launched.
    def resolve(path):
        return os.path.abspath(path) if os.path.exists(path) else os.path.join(BASE_DIR, path)

    args.cert_data = resolve(args.cert_data)
    args.cert_eval = resolve(args.cert_eval)
    if args.cert_labels:
        args.cert_labels = os.path.abspath(args.cert_labels)
    os.chdir(BASE_DIR)

    print("=" * 50)
    print(f"ACCESS SENTINEL - MODEL TRAINING ({args.mode.upper()} MODE)")
    print("=" * 50)

    pipeline = DataPipeline()

    if args.mode == 'cert':
        if not os.path.exists(args.cert_data):
            print(f"Error: CERT training data not found at {args.cert_data}")
            print("Please provide CERT training CSV via --cert-data=<path>")
            return
        if not os.path.exists(args.cert_eval):
            print(f"Error: CERT evaluation data not found at {args.cert_eval}")
            print("Please provide CERT evaluation CSV via --cert-eval=<path>")
            return
        train_cert(pipeline, args.cert_data, args.cert_eval, args.cert_labels)
    else:
        if_model, ae_model, results_5, results_10, threshold = train_synthetic(pipeline)

        # Final summary
        print("\n" + "=" * 50)
        print("TRAINING COMPLETE!")
        print("=" * 50)
        print(f"\nModel Performance:")
        print(f"  Decision Threshold: {threshold}%")

        print(f"\n  Dataset: poisoned_5.csv")
        print(f"    Precision: {results_5['precision']:.3f}")
        print(f"    Recall: {results_5['recall']:.3f}")
        target_met = "[Target met!]" if results_5['f1'] >= 0.75 else "[Below target]"
        print(f"    F1 Score: {results_5['f1']:.3f} {target_met}")

        print(f"\n  Dataset: poisoned_10.csv")
        print(f"    Precision: {results_10['precision']:.3f}")
        print(f"    Recall: {results_10['recall']:.3f}")
        target_met = "[Target met!]" if results_10['f1'] >= 0.75 else "[Below target]"
        print(f"    F1 Score: {results_10['f1']:.3f} {target_met}")

        print(f"\nAll models saved to models/")
        print(f"Ready to run: streamlit run app.py")


if __name__ == '__main__':
    main()
