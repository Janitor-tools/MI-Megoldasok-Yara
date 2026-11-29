"""GMM & BIRCH benchmark on dataset_v2.csv.

Compares probabilistic (Gaussian Mixture) and hierarchical (BIRCH)
clustering quality and runtime across multiple parameter combinations.

Output:
  - results_prob_hier.csv              — metric table
  - prob_hier_metrics_comparison.png   — comparison plot
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.cluster import Birch
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    calinski_harabasz_score,
    davies_bouldin_score,
    silhouette_score,
)
from sklearn.mixture import GaussianMixture
from sklearn.preprocessing import StandardScaler

RANDOM_STATE: int = 42
SILHOUETTE_SAMPLE: int = 10_000
DATASET_PATH: Path = Path("dataset_v2.csv")
RESULTS_PATH: Path = Path("results_prob_hier.csv")
PLOT_PATH: Path = Path("prob_hier_metrics_comparison.png")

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

GMM_N_COMPONENTS: list[int] = [2, 3, 4, 5, 6, 8]
GMM_COV_TYPES: list[str] = ["full", "diag"]

BIRCH_N_CLUSTERS: list[int] = [2, 3, 4, 5, 6, 8]
BIRCH_THRESHOLDS: list[float] = [0.5, 1.5]


def load_and_preprocess(path: Path) -> np.ndarray:
    df = pd.read_csv(path)
    X = df[FEATURES].values
    X = SimpleImputer(strategy="median").fit_transform(X)
    X = StandardScaler().fit_transform(X)
    return X


def run_gmm(X: np.ndarray, n_components: int, cov_type: str) -> dict[str, Any]:
    model = GaussianMixture(
        n_components=n_components,
        covariance_type=cov_type,
        random_state=RANDOM_STATE,
        n_init=3,
        max_iter=200,
    )
    t0 = time.perf_counter()
    labels = model.fit_predict(X)
    runtime = time.perf_counter() - t0

    sil = silhouette_score(
        X, labels, sample_size=SILHOUETTE_SAMPLE, random_state=RANDOM_STATE
    )
    dbi = davies_bouldin_score(X, labels)
    chi = calinski_harabasz_score(X, labels)

    return {
        "Algorithm": "GMM",
        "Params": f"n={n_components}, cov={cov_type}",
        "Num_Clusters": n_components,
        "Silhouette_Score": round(sil, 6),
        "Davies_Bouldin_Index": round(dbi, 6),
        "Calinski_Harabasz_Index": round(chi, 2),
        "Runtime_sec": round(runtime, 4),
    }


def run_birch(X: np.ndarray, n_clusters: int, threshold: float) -> dict[str, Any]:
    model = Birch(n_clusters=n_clusters, threshold=threshold)
    t0 = time.perf_counter()
    labels = model.fit_predict(X)
    runtime = time.perf_counter() - t0

    actual_clusters = len(np.unique(labels))

    result: dict[str, Any] = {
        "Algorithm": "BIRCH",
        "Params": f"n={n_clusters}, thr={threshold}",
        "Num_Clusters": actual_clusters,
        "Silhouette_Score": np.nan,
        "Davies_Bouldin_Index": np.nan,
        "Calinski_Harabasz_Index": np.nan,
        "Runtime_sec": round(runtime, 4),
    }

    if actual_clusters >= 2:
        try:
            result["Silhouette_Score"] = round(silhouette_score(
                X, labels, sample_size=SILHOUETTE_SAMPLE, random_state=RANDOM_STATE
            ), 6)
            result["Davies_Bouldin_Index"] = round(davies_bouldin_score(X, labels), 6)
            result["Calinski_Harabasz_Index"] = round(calinski_harabasz_score(X, labels), 2)
        except ValueError:
            pass

    return result


def plot_comparison(df: pd.DataFrame, path: Path) -> None:
    gmm = df[df["Algorithm"] == "GMM"]
    birch = df[df["Algorithm"] == "BIRCH"]

    fig, axes = plt.subplots(1, 2, figsize=(14, 5))

    ax1 = axes[0]
    for cov in GMM_COV_TYPES:
        subset = gmm[gmm["Params"].str.contains(f"cov={cov}")]
        ax1.plot(subset["Num_Clusters"], subset["Silhouette_Score"], "o-",
                 label=f"GMM ({cov})")
    for thr in BIRCH_THRESHOLDS:
        subset = birch[birch["Params"].str.contains(f"thr={thr}")]
        ax1.plot(subset["Num_Clusters"], subset["Silhouette_Score"], "s--",
                 label=f"BIRCH (thr={thr})")
    ax1.set_xlabel("Number of clusters")
    ax1.set_ylabel("Silhouette Score (higher is better)")
    ax1.set_title("Silhouette Score")
    ax1.legend(fontsize=8)
    ax1.grid(True, alpha=0.3)

    ax2 = axes[1]
    for cov in GMM_COV_TYPES:
        subset = gmm[gmm["Params"].str.contains(f"cov={cov}")]
        ax2.plot(subset["Num_Clusters"], subset["Davies_Bouldin_Index"], "o-",
                 label=f"GMM ({cov})")
    for thr in BIRCH_THRESHOLDS:
        subset = birch[birch["Params"].str.contains(f"thr={thr}")]
        ax2.plot(subset["Num_Clusters"], subset["Davies_Bouldin_Index"], "s--",
                 label=f"BIRCH (thr={thr})")
    ax2.set_xlabel("Number of clusters")
    ax2.set_ylabel("Davies-Bouldin Index (lower is better)")
    ax2.set_title("Davies-Bouldin Index")
    ax2.legend(fontsize=8)
    ax2.grid(True, alpha=0.3)

    fig.suptitle("GMM vs BIRCH — Clustering Metrics Comparison", fontsize=13)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
    print(f"Plot saved: {path}")


def main() -> None:
    print("Loading dataset...")
    X = load_and_preprocess(DATASET_PATH)
    print(f"Dataset: {X.shape[0]} samples, {X.shape[1]} features (scaled)\n")

    rows: list[dict[str, Any]] = []

    print("--- GaussianMixture (GMM) ---")
    for n in GMM_N_COMPONENTS:
        for cov in GMM_COV_TYPES:
            print(f"  n_components={n}, cov={cov} ...", end=" ", flush=True)
            result = run_gmm(X, n, cov)
            rows.append(result)
            print(
                f"Sil={result['Silhouette_Score']:.4f}  "
                f"DBI={result['Davies_Bouldin_Index']:.4f}  "
                f"CHI={result['Calinski_Harabasz_Index']:.0f}  "
                f"({result['Runtime_sec']:.2f}s)"
            )

    print("\n--- BIRCH ---")
    for n in BIRCH_N_CLUSTERS:
        for thr in BIRCH_THRESHOLDS:
            print(f"  n_clusters={n}, threshold={thr} ...", end=" ", flush=True)
            result = run_birch(X, n, thr)
            rows.append(result)
            print(
                f"Sil={result['Silhouette_Score']:.4f}  "
                f"DBI={result['Davies_Bouldin_Index']:.4f}  "
                f"CHI={result['Calinski_Harabasz_Index']:.0f}  "
                f"({result['Runtime_sec']:.2f}s)"
            )

    results = pd.DataFrame(rows)
    results.to_csv(RESULTS_PATH, index=False)
    print(f"\nResults saved: {RESULTS_PATH}")

    plot_comparison(results, PLOT_PATH)

    print("\n" + "=" * 60)
    print("BEST config per metric:")
    best_sil = results.loc[results["Silhouette_Score"].idxmax()]
    best_dbi = results.loc[results["Davies_Bouldin_Index"].idxmin()]
    best_chi = results.loc[results["Calinski_Harabasz_Index"].idxmax()]
    print(f"  Silhouette:       {best_sil['Algorithm']} {best_sil['Params']} = {best_sil['Silhouette_Score']:.4f}")
    print(f"  Davies-Bouldin:   {best_dbi['Algorithm']} {best_dbi['Params']} = {best_dbi['Davies_Bouldin_Index']:.4f}")
    print(f"  Calinski-Harabasz:{best_chi['Algorithm']} {best_chi['Params']} = {best_chi['Calinski_Harabasz_Index']:.0f}")
    print("=" * 60)


if __name__ == "__main__":
    main()
