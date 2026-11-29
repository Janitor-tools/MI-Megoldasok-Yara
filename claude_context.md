# Projekt állapot — MI Megoldások a Kibervédelemben (YARA)

## Utolsó frissítés: 2026-11-29

## Stratégiai pivot: 100% Unsupervised Clustering
A projekt iránya véglegesítve: az oktató NEM ad label-eket. A feladat 100%-ban Unsupervised Clustering a `dataset_v2.csv`-n (38 161 minta, 10 numerikus feature). A bemutató a jövő héten (2026-12 első hete).

### Csapatfelosztás
| Tag | Algoritmusok | Megközelítés |
|-----|-------------|--------------|
| **József** | K-Means, MiniBatchKMeans | Centroid-alapú |
| **Gyula** | DBSCAN, HDBSCAN | Sűrűség-alapú |
| **Attila** | GMM, BIRCH | Valószínűségi / Hierarchikus |

### Szabványos metrikák (közös CSV formátum)
Minden csapattag azonos oszlopnevekkel ad ki eredményt az összefésüléshez:
`Algorithm`, `Params`, `Num_Clusters`, `Silhouette_Score`, `Davies_Bouldin_Index`, `Calinski_Harabasz_Index`, `Runtime_sec`

## Repó struktúra
```
MI-Megoldasok-Yara/
├── archive_phase1/              # Régi pipeline (feature_extractor.yar, extract_features.py)
├── archive_supervised_draft/    # Supervised draft szkriptek (archivált, nem használt)
│   ├── ml_pipeline_skeleton.py  # RF + XGBoost (label-t igényel)
│   └── shap_explainer.py       # SHAP (label-t igényel)
├── Instrukciók/                 # Tanártól kapott anyagok
│   ├── peinfo1.yara
│   ├── peinfo2.yara
│   ├── data1.tgz               # (.gitignore-ban)
│   └── data2.tgz               # (.gitignore-ban)
├── data/raw/                    # data2.tgz kicsomagolva (.gitignore-ban)
├── build_dataset.py             # Feature kinyerő szkript
├── eda_and_clustering.py        # EDA: korreláció, PCA, K-Means klaszter profil
├── advanced_visualization.py    # t-SNE + Isolation Forest
├── experiment_kmeans.py         # József: K-Means & MiniBatchKMeans benchmark (K=2..10)
├── dataset_v2.csv               # Végleges adathalmaz (38161 sor, 10 feature + sha256 index)
├── dataset_v2_clustered.csv     # Adathalmaz + K-Means klaszter oszlop
├── results_kmeans.csv           # K-Means benchmark eredmények
├── kmeans_metrics_comparison.png # Silhouette & Davies-Bouldin összehasonlítás
├── requirements.txt
├── claude_context.md
├── peinfo1.yara
├── peinfo2.yara
└── *.png                        # Generált vizualizációk
```

## Architekturális döntések
- **Adatforrás:** Kizárólag `data2.tgz` (peinfo2.yara kimenet) — teljes szuperhalmaza data1-nek
- **Label:** NINCS — a projekt 100% Unsupervised
- **Feature-ök (10 db, végleges):**
  1. FileEntropy (float) — tömörítés/titkosítás jelzője
  2. FileSize (int) — fájlméret
  3. NumberOfSections (int) — PE szekciók száma
  4. SizeOfCode (int) — kód szekció mérete
  5. NumberOfImportedFunctions (int) — importált függvények száma
  6. ImportedDLLCount (int) — importált DLL-ek száma
  7. NumberOfResources (int) — erőforrások száma
  8. DllCharacteristics (int) — ASLR/DEP/NX bitmask
  9. MaxSectionEntropy (float, derived) — legmagasabb szekció-entrópia
  10. ChecksumMismatch (0/1, derived) — Checksum != CalculatedChecksum
- **Imphash:** Kihagyva — szigorúan 10 numerikus feature
- **Előfeldolgozás (standard):** median imputálás (MaxSectionEntropy: 538 NaN) + StandardScaler
- **Git policy:** Raw adatok és .tgz fájlok .gitignore-ban

## EDA & Unsupervised eredmények (2026-11-08)
- **Hiányzó értékek:** MaxSectionEntropy 538 NaN (1.4%) → median imputálva
- **Korrelációk:** Legerősebb: NumberOfSections↔ImportedDLLCount (0.50), NumberOfImportedFunctions↔ImportedDLLCount (0.49), FileEntropy↔MaxSectionEntropy (0.43)

### PCA dimenzióelemzés
- **2 komponens (vizualizációhoz):** PC1=20.82%, PC2=14.43%, összesen 35.25%
- **90% variancia eléréséhez:** 8 komponens kell (91.6%)
- **95% variancia eléréséhez:** 9 komponens kell (95.9%)

### Klaszter profil (K=3, Elbow heurisztika)
- **Cluster 1 (71.1%, 27131 minta):** "Tipikus malware" — közepes méret, magas entrópia (6.92)
- **Cluster 0 (28.2%, 10776 minta):** "Alacsony entrópiájú" — alacsony FileEntropy (4.85)
- **Cluster 2 (0.7%, 254 minta):** "Komplex outlierek" — 10.3x szekció, 28.3x erőforrás

### t-SNE & Isolation Forest
- **t-SNE:** 5000 mintás alminta, perplexity=30, KL divergencia=0.4843
- **Isolation Forest:** 1908 anomália (5.0%)
- **Keresztvalidáció:** K-Means Cluster 2 minták 73.2%-a IF anomália is

## Teljes klaszterezési benchmark eredmények (2026-11-29)

### Futtatott szkriptek
- `experiment_kmeans.py` — KMeans & MiniBatchKMeans, K=2..10
- `experiment_density.py` — DBSCAN (8 param kombináció) & HDBSCAN (4 min_cluster_size)
- `experiment_prob_hier.py` — GMM (6 n_components × 2 cov_type) & BIRCH (6 n_clusters × 2 threshold)
- `compare_all_models.py` — 54 konfiguráció összefésülése, top kiválasztás, prezentációs ábra

### Top eredmények (Silhouette alapján)
| Algoritmus | Params | Klaszterek | Silhouette | DBI | CHI | Futásidő |
|-----------|--------|------------|------------|-----|-----|---------|
| **BIRCH** | n=4, thr=1.5 | 4 | **0.8946** | **0.2136** | 2507 | 0.78s |
| HDBSCAN | min_cluster_size=150 | 42 | 0.7962 | 0.3668 | 27503 | 18.59s |
| DBSCAN | eps=2.0, min_samples=50 | 6 | 0.3731 | 0.5168 | 4931 | 20.68s |
| KMeans | K=2 | 2 | 0.3748 | 1.5064 | 4421 | 0.16s |
| GMM | n=2, cov=full | 2 | 0.3457 | 2.8041 | 2435 | 1.16s |
| MiniBatchKMeans | K=8 | 8 | 0.2715 | 1.1823 | 4356 | 0.04s |

**Győztes:** BIRCH (n_clusters=4, threshold=1.5) — Sil=0.89, DBI=0.21
**Megjegyzés:** A BIRCH és HDBSCAN kiugróan magas Silhouette-je részben azért, mert a BIRCH thr=1.5-tel durván szeparálja a pontokat, az HDBSCAN pedig ~50% zajt dob el és csak a sűrű magokat értékeli.

### Generált fájlok
- `results_kmeans.csv`, `results_density.csv`, `results_prob_hier.csv`
- `results_master_comparison.csv` — összevont tábla (54 sor)
- `kmeans_metrics_comparison.png`, `density_metrics_comparison.png`, `prob_hier_metrics_comparison.png`
- `master_algorithm_comparison.png` — prezentáció-kész összehasonlítás

## Archivált supervised kód
- `archive_supervised_draft/ml_pipeline_skeleton.py` — RF + XGBoost pipeline (label-re várt)
- `archive_supervised_draft/shap_explainer.py` — SHAP explainability (label-re várt)
- Ezek NEM részei az aktív projektnek, csak referenciának maradnak
