# MI Megoldások a Kibervédelemben — YARA Malware Clustering

Unsupervised clustering pipeline for Windows PE malware samples based on features extracted by YARA rules.

**Course:** MI Megoldások a Kibervédelemben (Óbudai Egyetem, 2026/27/1)  
**Team:** Éder Gyula, Géczi Attila, Szabados Jozef

---

## Project Overview

The instructor ran YARA rules (`peinfo2.yara`) on ~38,000 PE binaries and provided the raw extraction output. The project is **100% Unsupervised** — no labels are used. Each team member benchmarks a pair of clustering algorithms on the same `dataset_v2.csv` dataset, then we merge results into a unified comparison table.

### Team Assignments

| Member | Algorithms | Approach |
|--------|-----------|----------|
| **Szabados Jozef** | K-Means, MiniBatchKMeans | Centroid-based |
| **Éder Gyula** | DBSCAN, HDBSCAN | Density-based |
| **Géczi Attila** | GMM, BIRCH | Probabilistic / Hierarchical |

### Standard Metrics (everyone must report these)

Every experiment script must output a CSV with these exact columns so we can merge them:

| Column Name | Description |
|-------------|-------------|
| `Algorithm` | Algorithm name (e.g. KMeans, DBSCAN, GMM) |
| `Params` | Key parameter (e.g. K=3, eps=0.5, n_components=4) |
| `Num_Clusters` | Number of clusters found |
| `Silhouette_Score` | Silhouette coefficient (`sample_size=10000`, `random_state=42`); higher is better |
| `Davies_Bouldin_Index` | Davies-Bouldin index; lower is better |
| `Calinski_Harabasz_Index` | Calinski-Harabasz index; higher is better |
| `Runtime_sec` | Wall-clock runtime in seconds |

### Features (10, all numeric)

| # | Feature | Type | Description |
|---|---------|------|-------------|
| 1 | FileEntropy | float | Whole-file entropy (compression/encryption indicator) |
| 2 | FileSize | int | File size in bytes |
| 3 | NumberOfSections | int | PE section count |
| 4 | SizeOfCode | int | Code section size |
| 5 | NumberOfImportedFunctions | int | Imported function count |
| 6 | ImportedDLLCount | int | Imported DLL count |
| 7 | NumberOfResources | int | Resource count |
| 8 | DllCharacteristics | int | ASLR/DEP/NX bitmask |
| 9 | MaxSectionEntropy | float | Highest section entropy (derived) |
| 10 | ChecksumMismatch | 0/1 | Checksum != CalculatedChecksum (derived) |

---

## Quick Start

### 1. Clone & install dependencies

```bash
git clone https://github.com/Janitor-tools/MI-Megoldasok-Yara.git
cd MI-Megoldasok-Yara
pip install -r requirements.txt
```

### 2. Run EDA (no labels needed)

```bash
python eda_and_clustering.py
python advanced_visualization.py
```

### 3. Run all clustering benchmarks

```bash
python experiment_kmeans.py      # K-Means & MiniBatchKMeans (K=2..10)
python experiment_density.py     # DBSCAN & HDBSCAN
python experiment_prob_hier.py   # GMM & BIRCH
```

### 4. Run master comparison

```bash
python compare_all_models.py     # Merges all results, selects best configs, generates chart
```

Outputs:
- `results_kmeans.csv`, `results_density.csv`, `results_prob_hier.csv` — per-family metric tables
- `results_master_comparison.csv` — merged table (54 configurations)
- `master_algorithm_comparison.png` — presentation-ready bar chart

---

## Repository Structure

```
MI-Megoldasok-Yara/
├── archive_phase1/              # Legacy pipeline (archived)
├── archive_supervised_draft/    # Supervised draft scripts (archived, not used)
│   ├── ml_pipeline_skeleton.py  # RF + XGBoost (requires labels)
│   └── shap_explainer.py       # SHAP explainability (requires labels)
├── Instrukciók/                 # Instructor materials (.tgz in .gitignore)
├── data/raw/                    # Extracted YARA output (.gitignore)
├── build_dataset.py             # Raw YARA output -> dataset_v2.csv
├── eda_and_clustering.py        # EDA: correlation, PCA, K-Means, cluster profiling
├── advanced_visualization.py    # t-SNE + Isolation Forest
├── experiment_kmeans.py         # K-Means & MiniBatchKMeans benchmark
├── experiment_density.py        # DBSCAN & HDBSCAN benchmark
├── experiment_prob_hier.py      # GMM & BIRCH benchmark
├── compare_all_models.py        # Master comparison across all 6 algorithms
├── dataset_v2.csv               # Base dataset (38161 samples, 10 features)
├── dataset_v2_clustered.csv     # Dataset + K-Means cluster column
├── results_kmeans.csv           # K-Means benchmark results
├── results_density.csv          # Density-based benchmark results
├── results_prob_hier.csv        # GMM & BIRCH benchmark results
├── results_master_comparison.csv # Merged master table (54 configs)
├── requirements.txt             # Python dependencies
├── claude_context.md            # Project state & architectural decisions
├── peinfo1.yara                 # YARA rules (basic)
├── peinfo2.yara                 # YARA rules (extended, used for data)
└── *.png                        # Generated visualizations
```

---

## Key Findings

### EDA (Unsupervised)
- **3 natural clusters** found by K-Means (Elbow method): a dominant group (71%), a low-entropy group (28%), and a small outlier group (0.7%)
- **Cluster 2 outliers** have 10x more sections, 28x more resources, and 10x more DLLs than average — likely packed/obfuscated binaries
- **73.2% overlap** between K-Means Cluster 2 and Isolation Forest anomalies — cross-validation of the outlier signal
- **PCA:** 8 components needed for 90% variance, 9 for 95% — features carry independent information

### Algorithm Comparison (best config per algorithm, by Silhouette)

| Algorithm | Params | Clusters | Silhouette | DBI | CHI | Runtime |
|-----------|--------|----------|------------|-----|-----|---------|
| **BIRCH** | n=4, thr=1.5 | 4 | **0.8946** | **0.2136** | 2507 | 0.78s |
| HDBSCAN | min_cluster_size=150 | 42 | 0.7962 | 0.3668 | 27503 | 18.59s |
| DBSCAN | eps=2.0, min_samples=50 | 6 | 0.3731 | 0.5168 | 4931 | 20.68s |
| KMeans | K=2 | 2 | 0.3748 | 1.5064 | 4421 | 0.16s |
| GMM | n=2, cov=full | 2 | 0.3457 | 2.8041 | 2435 | 1.16s |
| MiniBatchKMeans | K=8 | 8 | 0.2715 | 1.1823 | 4356 | 0.04s |

**Winner:** BIRCH (n_clusters=4, threshold=1.5) with Silhouette=0.89 and DBI=0.21

---

## Preprocessing (standard for all team members)

1. Load `dataset_v2.csv` (38,161 samples, 10 numeric features)
2. Median imputation for missing values (`MaxSectionEntropy`: 538 NaN, 1.4%)
3. StandardScaler normalization
