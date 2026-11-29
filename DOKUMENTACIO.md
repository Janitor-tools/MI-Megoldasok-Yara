# MI Megoldások a Kibervédelemben — Projekt Dokumentáció

**Óbudai Egyetem, 2026/27/1. félév**  
**Csapat:** Éder Gyula, Géczi Attila, Szabados Jozef  
**Dátum:** 2026. november

---

## 1. Feladat és adatforrás

### 1.1 Feladatleírás

A projekt célja Windows PE (Portable Executable) malware minták **felügyelet nélküli klaszterezése** (Unsupervised Clustering) YARA szabályokkal kinyert strukturális jellemzők alapján. A feladat 100%-ban unsupervised: az oktató nem adott osztálycímkéket (label-eket), így a cél a minták természetes csoportosulásainak feltárása és a klaszterezési algoritmusok összehasonlító benchmarkja.

### 1.2 Adatforrás

- **Forrás:** Az oktató a `peinfo2.yara` YARA szabályt futtatta ~38 000 PE binárison
- **Nyers adat:** `data2.tgz` — 38 161 fájl YARA kimenete (a `data1.tgz` teljes szuperhalmaza)
- **Feldolgozott adathalmaz:** `dataset_v2.csv` — 38 161 sor, 10 numerikus feature + `sha256` azonosító
- **Felépítés:** A `build_dataset.py` szkript a nyers YARA kimenetből parszolja a strukturált CSV-t

### 1.3 Miért 100% Unsupervised?

Az oktató (megrendelő) a sha256 → label összerendelést nem adta meg, így klasszikus supervised tanulásra (osztályozás) nincs lehetőség. Ez reális ipari szcenárió: egy SOC (Security Operations Center) környezetben gyakran ismeretlen mintákat kell csoportosítani viselkedési mintázatok alapján, mielőtt a malware elemzők manuálisan kategorizálnák őket.

---

## 2. Feature Engineering

### 2.1 A 10 kiválasztott feature

| # | Feature | Típus | Leírás | Szakmai indoklás |
|---|---------|-------|--------|-----------------|
| 1 | `FileEntropy` | float | Teljes fájl entrópiája | Magas entrópia → tömörítés/titkosítás/pakolás jelzője, tipikus malware jellemző |
| 2 | `FileSize` | int | Fájlméret (byte) | A malware családok jellemzően eltérő méretkategóriákba esnek |
| 3 | `NumberOfSections` | int | PE szekciók száma | Anomálisan sok szekció → pakolt/obfuszkált bináris |
| 4 | `SizeOfCode` | int | Kódszekció mérete | A kód/adat arány informatív a bináris jellegéről |
| 5 | `NumberOfImportedFunctions` | int | Importált függvények száma | Alacsony → pakolt (a valódi importok futásidőben oldódnak fel) |
| 6 | `ImportedDLLCount` | int | Importált DLL-ek száma | A DLL-komplexitás a bináris funkcionalitását tükrözi |
| 7 | `NumberOfResources` | int | Erőforrások száma | Extrém sok erőforrás → adatrejtés vagy dropper viselkedés |
| 8 | `DllCharacteristics` | int | ASLR/DEP/NX bitmaszk | Biztonsági flag-ek jelenléte/hiánya kategorizáló erővel bír |
| 9 | `MaxSectionEntropy` | float | Legmagasabb szekció-entrópia (**derived**) | Célzottabb, mint a fájlszintű entrópia: egyetlen magas entrópiájú szekció is jelezhet titkosított payloadot |
| 10 | `ChecksumMismatch` | 0/1 | Checksum ≠ CalculatedChecksum (**derived**) | A PE header checksum eltérése klasszikus módosítás-indikátor |

### 2.2 Kihagyott feature-ök

- **Imphash:** Stringes hash — nem numerikus, a 10 feature-ös numerikus keretbe nem illik
- **Eredetileg tervezett egyéb stringek:** A tisztán numerikus pipeline-hoz 10 jellemzőre szűkítettünk

---

## 3. Adatelőkészítés

### 3.1 Hiányzó értékek kezelése

- **MaxSectionEntropy:** 538 NaN érték (1.4%) — **median imputálás** (`sklearn.impute.SimpleImputer(strategy='median')`)
- **Többi feature:** Teljes lefedettség, nincs hiányzó adat

### 3.2 Normalizáció

- **StandardScaler** (`sklearn.preprocessing.StandardScaler`): 0 átlag, 1 szórás minden feature-re
- **Indoklás:** A klaszterezési algoritmusok (K-Means, DBSCAN, HDBSCAN) euklideszi távolságon alapulnak — eltérő skálák (pl. FileSize: 0–100M vs. ChecksumMismatch: 0/1) torzítanák a távolságszámítást

### 3.3 Miért nem használtunk PCA-t a klaszterezéshez?

A PCA elemzés megmutatta, hogy:
- **8 komponens** kell a 90% variancia eléréséhez (91.6%)
- **9 komponens** kell a 95%-hoz (95.9%)
- Az első 2 komponens mindössze **35.25%** varianciát fed le

Ez azt jelenti, hogy a 10 feature viszonylag **ortogonális, független információt** hordoz — nincs domináns főkomponens, amihez redukálni lehetne. A PCA-val történő dimenziócsökkentés minimális lenne (10 → 8-9), miközben az interpretálhatóság elveszne. Ezért a klaszterezést az eredeti 10 (skálázott) feature-en végeztük.

---

## 4. EDA és anomália-detekció

### 4.1 Korrelációs struktúra

![Korrelációs mátrix](correlation_matrix.png)

Legfontosabb korrelációk:
- `NumberOfSections` ↔ `ImportedDLLCount`: **0.50** (komplex binárisok jellemzően több DLL-t importálnak)
- `NumberOfImportedFunctions` ↔ `ImportedDLLCount`: **0.49** (természetes: több DLL → több függvény)
- `FileEntropy` ↔ `MaxSectionEntropy`: **0.43** (a teljes fájl entrópia és a legmagasabb szekció-entrópia korrelál)

### 4.2 K-Means klaszter profil (K=3, Elbow heurisztika)

![Elbow diagram](elbow_plot.png)
![PCA K-Means klaszterek](pca_kmeans_clusters.png)

| Klaszter | Arány | Jellemzés |
|----------|-------|-----------|
| **Cluster 1** | 71.1% (27 131 minta) | „Tipikus malware" — közepes méret, magas entrópia (6.92), átlagos import komplexitás |
| **Cluster 0** | 28.2% (10 776 minta) | „Alacsony entrópiájú" — FileEntropy 4.85, kevés import (60 fn, 2.7 DLL), nagy kódszekció |
| **Cluster 2** | 0.7% (254 minta) | „Komplex outlierek" — 10.3× szekció (medián 89!), 28.3× erőforrás, 10.2× DLL |

### 4.3 t-SNE vizualizáció és Isolation Forest anomália-detekció

![t-SNE klaszterek](tsne_clusters.png)
![t-SNE anomáliák](tsne_anomalies.png)

- **t-SNE:** 5000 mintás alminta, perplexity=30, KL divergencia=0.4843
- **Isolation Forest:** 1 908 anomália (5.0%) a teljes adathalmazból
- **Keresztvalidáció:** A K-Means Cluster 2 minták **73.2%-a** az Isolation Forest szerint is anomália — az outlier szignál **két független módszerrel** megerősítve

---

## 5. Klaszterezési benchmark

### 5.1 Kísérleti elrendezés

54 konfigurációt teszteltünk 6 algoritmussal:

| Algoritmus | Típus | Konfigurációk száma | Paraméterek |
|-----------|-------|--------------------:|-------------|
| K-Means | Centroid | 9 | K = 2, 3, 4, 5, 6, 7, 8, 9, 10 |
| MiniBatchKMeans | Centroid | 9 | K = 2, 3, 4, 5, 6, 7, 8, 9, 10 |
| DBSCAN | Sűrűség | 8 | eps ∈ {0.5, 1.0, 1.5, 2.0} × min_samples ∈ {10, 50} |
| HDBSCAN | Sűrűség | 4 | min_cluster_size ∈ {50, 150, 500, 1000} |
| GMM | Valószínűségi | 12 | n_components ∈ {2,3,4,5,6,8} × cov_type ∈ {full, diag} |
| BIRCH | Hierarchikus | 12 | n_clusters ∈ {2,3,4,5,6,8} × threshold ∈ {0.5, 1.5} |

### 5.2 Metrikák

| Metrika | Leírás | Irány |
|---------|--------|-------|
| `Silhouette_Score` | Klaszter-kohézió vs. szeparáció (sample_size=10000) | ↑ magasabb a jobb |
| `Davies_Bouldin_Index` | Klaszter-átmérő / centroid-távolság arány | ↓ alacsonyabb a jobb |
| `Calinski_Harabasz_Index` | Klaszterek közötti / klaszteren belüli variancia | ↑ magasabb a jobb |
| `Runtime_sec` | Futásidő másodpercben | ↓ alacsonyabb a jobb |
| `Noise_Ratio_pct` | Zajként (label=-1) eldobott minták aránya | Csak DBSCAN/HDBSCAN |

### 5.3 Centroid-alapú algoritmusok (K-Means, MiniBatchKMeans)

![K-Means metrikák](kmeans_metrics_comparison.png)

| Metrika | K-Means legjobb | MiniBatchKMeans legjobb |
|---------|----------------|------------------------|
| Silhouette (↑) | K=2: **0.3748** | K=8: 0.2715 |
| DBI (↓) | K=10: **0.7909** | K=8: 1.1823 |
| CHI (↑) | K=10: **8865** | K=5: 5112 |
| Futásidő | 0.08–0.25s | **0.03–0.11s** (2–5× gyorsabb) |

**Megállapítás:** A MiniBatchKMeans 2–5× gyorsabb, de következetesen gyengébb minőséget produkál. A K-Means K=2 adja a legtisztább szétválást (Silhouette=0.37), míg K=9–10 finomabb tagolást mutat jobb DBI-vel.

### 5.4 Sűrűség-alapú algoritmusok (DBSCAN, HDBSCAN)

![Sűrűség-alapú metrikák](density_metrics_comparison.png)

**DBSCAN:**
- Erősen paraméterfüggő: eps=0.5-nál 103 klasztert és 8.3% zajt talál, eps=2.0-nál 6 klasztert és <1.5% zajt
- Legjobb Silhouette: eps=2.0, min_samples=50 → **0.3731** (6 klaszter, 1.3% zaj)

**HDBSCAN:**
- min_cluster_size=150 → Silhouette **0.7962**, DBI **0.3668** — de **56.8% zajt dob el!**
- A metrika csak a nem-zaj pontokra számítódik, ezért a magas Silhouette részben módszertani artifact

### 5.5 Valószínűségi és hierarchikus algoritmusok (GMM, BIRCH)

![GMM & BIRCH metrikák](prob_hier_metrics_comparison.png)

**GMM:**
- A 2 komponenses full covariance modell a legjobb: Silhouette **0.3457**
- DBI konzisztensen magas (1.77–2.80) — a Gauss-feltételezés nem illik tökéletesen az adatra

**BIRCH:**
- n=4, threshold=1.5 → Silhouette **0.8946**, DBI **0.2136** — **mindkét metrikán abszolút győztes**
- Alacsony threshold-dal (thr=0.5) az n=2 és n=3 konfigurációk csupán 1 klasztert hoztak létre
- A thr=1.5 aggresszív előszűrést jelent: a CF-fa durván összevonja a közel eső pontokat

### 5.6 Összehasonlító táblázat (legjobb konfiguráció algoritmusonként)

![Mester összehasonlítás](master_algorithm_comparison.png)

| Algoritmus | Paraméterek | Klaszterek | Silhouette | DBI | CHI | Futásidő | Zaj% |
|-----------|-------------|:----------:|:----------:|:---:|:---:|:--------:|:----:|
| **BIRCH** | n=4, thr=1.5 | 4 | **0.8946** | **0.2136** | 2 507 | 0.78s | — |
| HDBSCAN | mcs=150 | 42 | 0.7962 | 0.3668 | 27 503 | 18.59s | 56.8% |
| DBSCAN | eps=2.0, ms=50 | 6 | 0.3731 | 0.5168 | 4 931 | 20.68s | 1.3% |
| KMeans | K=2 | 2 | 0.3748 | 1.5064 | 4 421 | 0.16s | — |
| GMM | n=2, full | 2 | 0.3457 | 2.8041 | 2 435 | 1.16s | — |
| MiniBatchKMeans | K=8 | 8 | 0.2715 | 1.1823 | 4 356 | 0.04s | — |

---

## 6. Kritikai értékelés

### 6.1 A Silhouette-paradoxon: BIRCH és HDBSCAN vs. K-Means

A nyers Silhouette Score alapján a BIRCH (0.89) és a HDBSCAN (0.80) messze felülmúlják a K-Means-t (0.37). Azonban **ez nem jelenti automatikusan, hogy jobb klaszterezést végeznek:**

**BIRCH (threshold=1.5):**
- A magas threshold aggresszív előszűrést jelent: a CF-fa (Clustering Feature Tree) nagy sugarú csomópontokat épít
- Az alacsony n_clusters (2–3) konfigurációknál **egyetlen klasztert** hoz létre, ami azt jelzi, hogy a thr=1.5 mellett az összes pont „azonos környékbe" esik
- A 4 klaszterrel kapott 0.89-es Silhouette valós struktúrát tükröz, de a threshold nagysága korlátozza a finomabb tagolás lehetőségét

**HDBSCAN (min_cluster_size=150):**
- **56.8% zajt dob el** — a Silhouette/DBI/CHI metrikák kizárólag a maradék 43.2%-ra számítódnak
- Ha csak a legsűrűbb magokat értékeljük, természetes, hogy a kohézió magas
- A 42 klaszter arra utal, hogy az HDBSCAN sok kis, kompakt csoportot talál a sűrű régiókban

**K-Means (K=2):**
- **100% lefedettség** — minden mintát beosztja, egy pontot sem dob el
- A 0.37-es Silhouette az összes 38 161 mintára vonatkozik
- Ez a legfairebb benchmark, mert nem szelektál

### 6.2 K-Means vs. MiniBatchKMeans trade-off

| Szempont | K-Means | MiniBatchKMeans |
|----------|---------|----------------|
| Sebesség | 0.08–0.25s | 0.03–0.11s (**2–5× gyorsabb**) |
| Silhouette (K=2) | 0.3748 | 0.1645 |
| Konvergencia | Globálisabb (n_init=10) | Sztochasztikus mini-batch-ek |
| Skálázhatóság | ~38K mintánál még gyors | Millió+ mintás adatnál előnyös |

A MiniBatchKMeans a 38 161 mintás adathalmazon nem hoz érdemi sebességelőnyt (a teljes K-Means is <0.3s), miközben a minőség konzisztensen gyengébb. Nagy (1M+) adathalmazoknál lenne indokolt.

### 6.3 Algoritmikus ajánlás éles SOC/malware triage környezetbe

1. **Első szűrés (triage):** K-Means K=3 (Silhouette=0.34, DBI=1.07) — gyors, determinisztikus, 100% lefedettség, interpretálható klaszter-profilokkal (ld. 4.2 szekció)
2. **Anomália-jelölés:** HDBSCAN min_cluster_size=150 párhuzamos futtatása — a zajként jelölt minták (~57%) prioritásos manuális elemzésre kerülnek
3. **Finomhangolás:** BIRCH n=4–6 a prefilterezett (nem-outlier) halmazon — gyors és jó szeparáció a főbb csoportok között

---

## 7. Reprodukálhatóság

Minden kísérlet determinisztikus (`random_state=42`, `n_init=10` ahol releváns). A teljes pipeline újrafuttatása:

```bash
pip install -r requirements.txt
python experiment_kmeans.py        # K-Means & MiniBatchKMeans
python experiment_density.py       # DBSCAN & HDBSCAN
python experiment_prob_hier.py     # GMM & BIRCH
python compare_all_models.py       # Összefésülés + ábra
```

---

## 8. Hivatkozások

- Scikit-learn dokumentáció: Clustering módszerek összehasonlítása
- YARA szabályok: `peinfo2.yara` (bővített PE header extrakció)
- Adathalmaz: 38 161 Windows PE minta, Óbudai Egyetem kurzus anyag
