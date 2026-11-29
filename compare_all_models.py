"""Master comparison of all clustering algorithms.

Reads results_kmeans.csv, results_density.csv, results_prob_hier.csv,
merges them, selects the best config per algorithm, and generates
a presentation-ready comparison chart.

Output:
  - results_master_comparison.csv     — merged table
  - master_algorithm_comparison.png   — bar chart of best configs
"""

from __future__ import annotations

from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

RESULTS_FILES: list[Path] = [
    Path("results_kmeans.csv"),
    Path("results_density.csv"),
    Path("results_prob_hier.csv"),
]
MASTER_PATH: Path = Path("results_master_comparison.csv")
PLOT_PATH: Path = Path("master_algorithm_comparison.png")

ALGORITHMS_ORDER: list[str] = [
    "KMeans", "MiniBatchKMeans", "DBSCAN", "HDBSCAN", "GMM", "BIRCH",
]


def load_all() -> pd.DataFrame:
    frames = []
    for p in RESULTS_FILES:
        if p.exists():
            frames.append(pd.read_csv(p))
            print(f"  Loaded {p} ({len(frames[-1])} rows)")
        else:
            print(f"  WARNING: {p} not found, skipping")
    return pd.concat(frames, ignore_index=True)


def best_per_algorithm(df: pd.DataFrame) -> pd.DataFrame:
    valid = df.dropna(subset=["Silhouette_Score"])
    if valid.empty:
        return pd.DataFrame()

    best_rows = []
    for algo in ALGORITHMS_ORDER:
        algo_df = valid[valid["Algorithm"] == algo]
        if algo_df.empty:
            continue
        best_idx = algo_df["Silhouette_Score"].idxmax()
        best_rows.append(valid.loc[best_idx])

    return pd.DataFrame(best_rows).reset_index(drop=True)


def plot_master(best: pd.DataFrame, path: Path) -> None:
    n = len(best)
    x = np.arange(n)
    width = 0.28

    fig, ax1 = plt.subplots(figsize=(14, 6))

    color_sil = "#2196F3"
    color_dbi = "#FF5722"
    color_rt = "#4CAF50"

    bars1 = ax1.bar(x - width, best["Silhouette_Score"], width,
                     label="Silhouette Score (↑)", color=color_sil, alpha=0.85)
    bars2 = ax1.bar(x, best["Davies_Bouldin_Index"], width,
                     label="Davies-Bouldin Index (↓)", color=color_dbi, alpha=0.85)

    ax2 = ax1.twinx()
    bars3 = ax2.bar(x + width, best["Runtime_sec"], width,
                     label="Runtime (sec)", color=color_rt, alpha=0.65)

    labels = [f"{row['Algorithm']}\n({row['Params']})" for _, row in best.iterrows()]
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, fontsize=8, ha="center")
    ax1.set_ylabel("Score")
    ax2.set_ylabel("Runtime (seconds)")

    for bar in bars1:
        ax1.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.005,
                 f"{bar.get_height():.3f}", ha="center", va="bottom", fontsize=7)
    for bar in bars2:
        ax1.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.005,
                 f"{bar.get_height():.3f}", ha="center", va="bottom", fontsize=7)
    for bar in bars3:
        ax2.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.002,
                 f"{bar.get_height():.2f}s", ha="center", va="bottom", fontsize=7)

    lines1, labels1 = ax1.get_legend_handles_labels()
    lines2, labels2 = ax2.get_legend_handles_labels()
    ax1.legend(lines1 + lines2, labels1 + labels2, loc="upper right", fontsize=8)

    ax1.set_title("Best Configuration per Algorithm — Clustering Comparison", fontsize=13)
    ax1.grid(True, alpha=0.2, axis="y")
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
    print(f"Plot saved: {path}")


def main() -> None:
    print("Loading all result files...")
    master = load_all()
    master.to_csv(MASTER_PATH, index=False)
    print(f"\nMaster table saved: {MASTER_PATH} ({len(master)} total rows)\n")

    best = best_per_algorithm(master)
    if best.empty:
        print("No valid results to compare.")
        return

    print("=" * 80)
    print("BEST CONFIGURATION PER ALGORITHM (by Silhouette Score)")
    print("=" * 80)

    header = (
        f"| {'Algorithm':<18} | {'Params':<32} | {'K':>3} | "
        f"{'Silhouette':>10} | {'DBI':>8} | {'CHI':>10} | {'Runtime':>8} |"
    )
    sep = "|" + "-" * 20 + "|" + "-" * 34 + "|" + "-" * 5 + "|" + "-" * 12 + "|" + "-" * 10 + "|" + "-" * 12 + "|" + "-" * 10 + "|"
    print(header)
    print(sep)

    for _, row in best.iterrows():
        sil = f"{row['Silhouette_Score']:.4f}" if not pd.isna(row["Silhouette_Score"]) else "NaN"
        dbi = f"{row['Davies_Bouldin_Index']:.4f}" if not pd.isna(row["Davies_Bouldin_Index"]) else "NaN"
        chi = f"{row['Calinski_Harabasz_Index']:.0f}" if not pd.isna(row["Calinski_Harabasz_Index"]) else "NaN"
        rt = f"{row['Runtime_sec']:.2f}s"
        nc = f"{int(row['Num_Clusters'])}" if not pd.isna(row["Num_Clusters"]) else "?"
        print(
            f"| {row['Algorithm']:<18} | {row['Params']:<32} | {nc:>3} | "
            f"{sil:>10} | {dbi:>8} | {chi:>10} | {rt:>8} |"
        )

    print(sep)

    overall_best = best.loc[best["Silhouette_Score"].idxmax()]
    print(f"\n>>> OVERALL BEST (Silhouette): {overall_best['Algorithm']} "
          f"({overall_best['Params']}) = {overall_best['Silhouette_Score']:.4f}")

    valid_dbi = best.dropna(subset=["Davies_Bouldin_Index"])
    if not valid_dbi.empty:
        overall_best_dbi = valid_dbi.loc[valid_dbi["Davies_Bouldin_Index"].idxmin()]
        print(f">>> OVERALL BEST (DBI):        {overall_best_dbi['Algorithm']} "
              f"({overall_best_dbi['Params']}) = {overall_best_dbi['Davies_Bouldin_Index']:.4f}")

    plot_master(best, PLOT_PATH)


if __name__ == "__main__":
    main()
