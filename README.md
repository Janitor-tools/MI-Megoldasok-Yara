# MI Megoldások a Kibervédelemben — YARA Malware Clustering

Unsupervised clustering pipeline for Windows PE malware samples based on features extracted by YARA rules.

**Course:** MI Megoldások a Kibervédelemben (Óbudai Egyetem, 2026/27/1)  
**Team:** József, Gyula, Attila

---

## Project Overview

The instructor ran YARA rules (`peinfo2.yara`) on ~38,000 PE binaries and provided the raw extraction output. The project is **100% Unsupervised** — no labels are used. Each team member benchmarks a pair of clustering algorithms on the same `dataset_v2.csv` dataset, then we merge results into a unified comparison table.

### Team Assignments

| Member | Algorithms | Approach |
|--------|-----------|----------|
| **József** | K-Means, MiniBatchKMeans | Centroid-based |
| **Gyula** | DBSCAN, HDBSCAN | Density-based |
| **Attila** | GMM, BIRCH | Probabilistic / Hierarchical |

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

### 3. Run József's K-Means benchmark

```bash
python experiment_kmeans.py
```

Outputs:
- `results_kmeans.csv` — metric table for K-Means & MiniBatchKMeans (K=2..10)
- `kmeans_metrics_comparison.png` — Silhouette & Davies-Bouldin curves

### 4. Run Gyula's density-based benchmark

```bash
python experiment_dbscan.py   # (Gyula's script)
```

### 5. Run Attila's probabilistic benchmark

```bash
python experiment_gmm.py      # (Attila's script)
```

### 6. Merge all results

```bash
# Concatenate all result CSVs for the final comparison:
# results_kmeans.csv + results_dbscan.csv + results_gmm.csv
```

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
├── experiment_kmeans.py         # József: K-Means & MiniBatchKMeans benchmark
├── dataset_v2.csv               # Base dataset (38161 samples, 10 features)
├── dataset_v2_clustered.csv     # Dataset + K-Means cluster column
├── results_kmeans.csv           # K-Means benchmark results
├── requirements.txt             # Python dependencies
├── claude_context.md            # Project state & architectural decisions
├── peinfo1.yara                 # YARA rules (basic)
├── peinfo2.yara                 # YARA rules (extended, used for data)
└── *.png                        # Generated visualizations
```

---

## Key Findings (Unsupervised EDA)

- **3 natural clusters** found by K-Means (Elbow method): a dominant group (71%), a low-entropy group (28%), and a small outlier group (0.7%)
- **Cluster 2 outliers** have 10x more sections, 28x more resources, and 10x more DLLs than average — likely packed/obfuscated binaries
- **73.2% overlap** between K-Means Cluster 2 and Isolation Forest anomalies — cross-validation of the outlier signal
- **PCA:** 8 components needed for 90% variance, 9 for 95% — features carry independent information
- **Strongest correlations:** NumberOfSections - ImportedDLLCount (0.50), NumberOfImportedFunctions - ImportedDLLCount (0.49)

---

## Preprocessing (standard for all team members)

1. Load `dataset_v2.csv` (38,161 samples, 10 numeric features)
2. Median imputation for missing values (`MaxSectionEntropy`: 538 NaN, 1.4%)
3. StandardScaler normalization
