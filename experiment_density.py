"""DBSCAN & HDBSCAN benchmark on dataset_v2.csv.

Compares density-based clustering quality and runtime across
multiple parameter combinations.

Output:
  - results_density.csv              — metric table
  - density_metrics_comparison.png   — bar chart comparison
"""

from __future__ import annotations

import time
import warnings
from pathlib import Path
from typing import Any

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.cluster import DBSCAN, HDBSCAN
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    calinski_harabasz_score,
    davies_bouldin_score,
    silhouette_score,
)
from sklearn.preprocessing import StandardScaler

RANDOM_STATE: int = 42
SILHOUETTE_SAMPLE: int = 10_000
DATASET_PATH: Path = Path("dataset_v2.csv")
RESULTS_PATH: Path = Path("results_density.csv")
PLOT_PATH: Path = Path("density_metrics_comparison.png")

FEATURES: list[str] = [
    "FileEntropy",
    "FileSize",
    "NumberOfSections",
    "SizeOfCode",
    "NumberOfImportedFunctions",
    "ImportedDLLCount",
    "NumberOfResources",
    "DllCharacteristics",
    "MaxSectionEntropy",
    "ChecksumMismatch",
]

DBSCAN_PARAMS: list[dict[str, Any]] = [
    {"eps": 0.5, "min_samples": 10},
    {"eps": 0.5, "min_samples": 50},
    {"eps": 1.0, "min_samples": 10},
    {"eps": 1.0, "min_samples": 50},
    {"eps": 1.5, "min_samples": 10},
    {"eps": 1.5, "min_samples": 50},
    {"eps": 2.0, "min_samples": 10},
    {"eps": 2.0, "min_samples": 50},
]

HDBSCAN_PARAMS: list[dict[str, int]] = [
    {"min_cluster_size": 50},
    {"min_cluster_size": 150},
    {"min_cluster_size": 500},
    {"min_cluster_size": 1000},
]


def load_and_preprocess(path: Path) -> np.ndarray:
    df = pd.read_csv(path)
    X = df[FEATURES].values
    X = SimpleImputer(strategy="median").fit_transform(X)
    X = StandardScaler().fit_transform(X)
    return X


def safe_metrics(
    X: np.ndarray, labels: np.ndarray
) -> tuple[float | float, float | float, float | float]:
    unique = set(labels)
    unique.discard(-1)
    n_clusters = len(unique)
    non_noise_mask = labels != -1
    n_non_noise = non_noise_mask.sum()

    if n_clusters < 2 or n_non_noise < 2:
        return np.nan, np.nan, np.nan

    X_eval = X[non_noise_mask]
    labels_eval = labels[non_noise_mask]

    unique_eval = set(labels_eval)
    if len(unique_eval) < 2:
        return np.nan, np.nan, np.nan

    sil = silhouette_score(
        X_eval, labels_eval, sample_size=min(SILHOUETTE_SAMPLE, len(X_eval)),
        random_state=RANDOM_STATE,
    )
    dbi = davies_bouldin_score(X_eval, labels_eval)
    chi = calinski_harabasz_score(X_eval, labels_eval)
    return sil, dbi, chi


def run_dbscan(X: np.ndarray, eps: float, min_samples: int) -> dict[str, Any]:
    model = DBSCAN(eps=eps, min_samples=min_samples, n_jobs=-1)
    t0 = time.perf_counter()
    labels = model.fit_predict(X)
    runtime = time.perf_counter() - t0

    n_clusters = len(set(labels) - {-1})
    noise_ratio = (labels == -1).sum() / len(labels) * 100
    sil, dbi, chi = safe_metrics(X, labels)

    return {
        "Algorithm": "DBSCAN",
        "Params": f"eps={eps}, min_samples={min_samples}",
        "Num_Clusters": n_clusters,
        "Silhouette_Score": round(sil, 6) if not np.isnan(sil) else np.nan,
        "Davies_Bouldin_Index": round(dbi, 6) if not np.isnan(dbi) else np.nan,
        "Calinski_Harabasz_Index": round(chi, 2) if not np.isnan(chi) else np.nan,
        "Runtime_sec": round(runtime, 4),
        "Noise_Ratio_pct": round(noise_ratio, 2),
    }


def run_hdbscan(X: np.ndarray, min_cluster_size: int) -> dict[str, Any]:
    model = HDBSCAN(min_cluster_size=min_cluster_size)
    t0 = time.perf_counter()
    labels = model.fit_predict(X)
    runtime = time.perf_counter() - t0

    n_clusters = len(set(labels) - {-1})
    noise_ratio = (labels == -1).sum() / len(labels) * 100
    sil, dbi, chi = safe_metrics(X, labels)

    return {
        "Algorithm": "HDBSCAN",
        "Params": f"min_cluster_size={min_cluster_size}",
        "Num_Clusters": n_clusters,
        "Silhouette_Score": round(sil, 6) if not np.isnan(sil) else np.nan,
        "Davies_Bouldin_Index": round(dbi, 6) if not np.isnan(dbi) else np.nan,
        "Calinski_Harabasz_Index": round(chi, 2) if not np.isnan(chi) else np.nan,
        "Runtime_sec": round(runtime, 4),
        "Noise_Ratio_pct": round(noise_ratio, 2),
    }


def plot_comparison(df: pd.DataFrame, path: Path) -> None:
    valid = df.dropna(subset=["Silhouette_Score"])
    if valid.empty:
        print("No valid results to plot.")
        return

    fig, axes = plt.subplots(1, 2, figsize=(14, 6))

    labels_x = valid["Algorithm"] + "\n" + valid["Params"]
    colors = ["#1f77b4" if a == "DBSCAN" else "#ff7f0e" for a in valid["Algorithm"]]

    ax1 = axes[0]
    ax1.barh(range(len(valid)), valid["Silhouette_Score"], color=colors)
    ax1.set_yticks(range(len(valid)))
    ax1.set_yticklabels(labels_x, fontsize=7)
    ax1.set_xlabel("Silhouette Score (higher is better)")
    ax1.set_title("Silhouette Score")
    ax1.grid(True, alpha=0.3, axis="x")

    ax2 = axes[1]
    valid_dbi = valid.dropna(subset=["Davies_Bouldin_Index"])
    if not valid_dbi.empty:
        labels_x2 = valid_dbi["Algorithm"] + "\n" + valid_dbi["Params"]
        colors2 = ["#1f77b4" if a == "DBSCAN" else "#ff7f0e" for a in valid_dbi["Algorithm"]]
        ax2.barh(range(len(valid_dbi)), valid_dbi["Davies_Bouldin_Index"], color=colors2)
        ax2.set_yticks(range(len(valid_dbi)))
        ax2.set_yticklabels(labels_x2, fontsize=7)
    ax2.set_xlabel("Davies-Bouldin Index (lower is better)")
    ax2.set_title("Davies-Bouldin Index")
    ax2.grid(True, alpha=0.3, axis="x")

    fig.suptitle("DBSCAN vs HDBSCAN — Clustering Metrics", fontsize=13)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
    print(f"Plot saved: {path}")


def main() -> None:
    warnings.filterwarnings("ignore", category=FutureWarning)
    print("Loading dataset...")
    X = load_and_preprocess(DATASET_PATH)
    print(f"Dataset: {X.shape[0]} samples, {X.shape[1]} features (scaled)\n")

    rows: list[dict[str, Any]] = []

    print("--- DBSCAN ---")
    for p in DBSCAN_PARAMS:
        print(f"  eps={p['eps']}, min_samples={p['min_samples']} ...", end=" ", flush=True)
        result = run_dbscan(X, p["eps"], p["min_samples"])
        rows.append(result)
        sil_str = f"{result['Silhouette_Score']:.4f}" if not np.isnan(result.get("Silhouette_Score", np.nan)) else "NaN"
        print(
            f"clusters={result['Num_Clusters']}  noise={result['Noise_Ratio_pct']:.1f}%  "
            f"Sil={sil_str}  ({result['Runtime_sec']:.2f}s)"
        )

    print("\n--- HDBSCAN ---")
    for p in HDBSCAN_PARAMS:
        print(f"  min_cluster_size={p['min_cluster_size']} ...", end=" ", flush=True)
        result = run_hdbscan(X, p["min_cluster_size"])
        rows.append(result)
        sil_str = f"{result['Silhouette_Score']:.4f}" if not np.isnan(result.get("Silhouette_Score", np.nan)) else "NaN"
        print(
            f"clusters={result['Num_Clusters']}  noise={result['Noise_Ratio_pct']:.1f}%  "
            f"Sil={sil_str}  ({result['Runtime_sec']:.2f}s)"
        )

    results = pd.DataFrame(rows)
    results.to_csv(RESULTS_PATH, index=False)
    print(f"\nResults saved: {RESULTS_PATH}")

    plot_comparison(results, PLOT_PATH)

    valid = results.dropna(subset=["Silhouette_Score"])
    if not valid.empty:
        print("\n" + "=" * 60)
        print("BEST config per metric:")
        best_sil = valid.loc[valid["Silhouette_Score"].idxmax()]
        print(f"  Silhouette:     {best_sil['Algorithm']} {best_sil['Params']} = {best_sil['Silhouette_Score']:.4f}")
        valid_dbi = valid.dropna(subset=["Davies_Bouldin_Index"])
        if not valid_dbi.empty:
            best_dbi = valid_dbi.loc[valid_dbi["Davies_Bouldin_Index"].idxmin()]
            print(f"  Davies-Bouldin: {best_dbi['Algorithm']} {best_dbi['Params']} = {best_dbi['Davies_Bouldin_Index']:.4f}")
        print("=" * 60)
    else:
        print("\nNo valid clustering results (all runs produced <=1 cluster or all noise).")


if __name__ == "__main__":
    main()
