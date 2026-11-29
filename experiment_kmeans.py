"""K-Means & MiniBatchKMeans benchmark on dataset_v2.csv.

Compares clustering quality (Silhouette, Davies-Bouldin, Calinski-Harabasz)
and runtime across K=2..10 for both algorithms.

Output:
  - results_kmeans.csv   — metric table
  - kmeans_metrics_comparison.png — Silhouette & Davies-Bouldin curves
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.cluster import KMeans, MiniBatchKMeans
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    calinski_harabasz_score,
    davies_bouldin_score,
    silhouette_score,
)
from sklearn.preprocessing import StandardScaler

RANDOM_STATE: int = 42
SILHOUETTE_SAMPLE: int = 10_000
K_RANGE: range = range(2, 11)
DATASET_PATH: Path = Path("dataset_v2.csv")
RESULTS_PATH: Path = Path("results_kmeans.csv")
PLOT_PATH: Path = Path("kmeans_metrics_comparison.png")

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


def load_and_preprocess(path: Path) -> np.ndarray:
    df = pd.read_csv(path)
    X = df[FEATURES].values
    X = SimpleImputer(strategy="median").fit_transform(X)
    X = StandardScaler().fit_transform(X)
    return X


def run_clustering(
    X: np.ndarray,
    algorithm: str,
    k: int,
) -> dict[str, Any]:
    if algorithm == "KMeans":
        model = KMeans(
            n_clusters=k,
            init="k-means++",
            n_init=10,
            random_state=RANDOM_STATE,
        )
    else:
        model = MiniBatchKMeans(
            n_clusters=k,
            init="k-means++",
            n_init=10,
            random_state=RANDOM_STATE,
            batch_size=1024,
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
        "Algorithm": algorithm,
        "Params": f"K={k}",
        "Num_Clusters": k,
        "Silhouette_Score": round(sil, 6),
        "Davies_Bouldin_Index": round(dbi, 6),
        "Calinski_Harabasz_Index": round(chi, 2),
        "Runtime_sec": round(runtime, 4),
    }


def plot_comparison(df: pd.DataFrame, path: Path) -> None:
    km = df[df["Algorithm"] == "KMeans"]
    mbkm = df[df["Algorithm"] == "MiniBatchKMeans"]

    fig, axes = plt.subplots(1, 2, figsize=(14, 5))

    ax1 = axes[0]
    ax1.plot(km["Num_Clusters"], km["Silhouette_Score"], "o-", label="KMeans")
    ax1.plot(mbkm["Num_Clusters"], mbkm["Silhouette_Score"], "s--", label="MiniBatchKMeans")
    ax1.set_xlabel("K (number of clusters)")
    ax1.set_ylabel("Silhouette Score (higher is better)")
    ax1.set_title("Silhouette Score vs K")
    ax1.legend()
    ax1.grid(True, alpha=0.3)
    ax1.set_xticks(list(K_RANGE))

    ax2 = axes[1]
    ax2.plot(km["Num_Clusters"], km["Davies_Bouldin_Index"], "o-", label="KMeans")
    ax2.plot(mbkm["Num_Clusters"], mbkm["Davies_Bouldin_Index"], "s--", label="MiniBatchKMeans")
    ax2.set_xlabel("K (number of clusters)")
    ax2.set_ylabel("Davies-Bouldin Index (lower is better)")
    ax2.set_title("Davies-Bouldin Index vs K")
    ax2.legend()
    ax2.grid(True, alpha=0.3)
    ax2.set_xticks(list(K_RANGE))

    fig.suptitle("K-Means vs MiniBatchKMeans — Clustering Metrics Comparison", fontsize=13)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
    print(f"Plot saved: {path}")


def main() -> None:
    print("Loading dataset...")
    X = load_and_preprocess(DATASET_PATH)
    print(f"Dataset: {X.shape[0]} samples, {X.shape[1]} features (scaled)\n")

    rows: list[dict[str, Any]] = []
    for algo in ("KMeans", "MiniBatchKMeans"):
        for k in K_RANGE:
            print(f"  {algo} K={k} ...", end=" ", flush=True)
            result = run_clustering(X, algo, k)
            rows.append(result)
            print(
                f"Sil={result['Silhouette_Score']:.4f}  "
                f"DBI={result['Davies_Bouldin_Index']:.4f}  "
                f"CHI={result['Calinski_Harabasz_Index']:.0f}  "
                f"({result['Runtime_sec']:.2f}s)"
            )
        print()

    results = pd.DataFrame(rows)
    results.to_csv(RESULTS_PATH, index=False)
    print(f"Results saved: {RESULTS_PATH}\n")

    plot_comparison(results, PLOT_PATH)

    print("=" * 60)
    print("BEST K per metric (KMeans):")
    km = results[results["Algorithm"] == "KMeans"]
    best_sil = km.loc[km["Silhouette_Score"].idxmax()]
    best_dbi = km.loc[km["Davies_Bouldin_Index"].idxmin()]
    best_chi = km.loc[km["Calinski_Harabasz_Index"].idxmax()]
    print(f"  Silhouette:       {best_sil['Params']} = {best_sil['Silhouette_Score']:.4f}")
    print(f"  Davies-Bouldin:   {best_dbi['Params']} = {best_dbi['Davies_Bouldin_Index']:.4f}")
    print(f"  Calinski-Harabasz:{best_chi['Params']} = {best_chi['Calinski_Harabasz_Index']:.0f}")
    print("=" * 60)


if __name__ == "__main__":
    main()
