# -*- coding: utf-8 -*-
"""Build the official NIK-branded DOCX documentation from the university template.

Reads: Beadandó/SZD_DM_Word_dolgozat_sablon_2025 (1).docx (template)
Writes: Beadandó/MI_YARA_Malware_Clustering_Dokumentacio.docx
"""

from __future__ import annotations

from pathlib import Path

from docx import Document
from docx.shared import Inches, Pt, Cm
from docx.enum.text import WD_ALIGN_PARAGRAPH

TEMPLATE = Path("Beadandó/SZD_DM_Word_dolgozat_sablon_2025 (1).docx")
OUTPUT = Path("Beadandó/MI_YARA_Malware_Clustering_Dokumentacio.docx")

TITLE_HU = "Felügyelet nélküli gépi tanulási algoritmusok összehasonlítása Windows PE kártevők YARA-jellemzői alapján"
TITLE_EN = "Comparison of Unsupervised Machine Learning Algorithms Based on YARA Features of Windows PE Malware"
AUTHORS = "Éder Gyula, Géczi Attila, Szabados Jozef"
COURSE = "MI-alapú megoldások a kibervédelemben"
SEMESTER = "2026/27/1"

IMAGES = [
    ("correlation_matrix.png", "1. ábra: Feature korrelációs mátrix"),
    ("elbow_plot.png", "2. ábra: Elbow diagram (optimális K kiválasztása)"),
    ("pca_kmeans_clusters.png", "3. ábra: PCA 2D vetület K-Means klaszterekkel"),
    ("tsne_clusters.png", "4. ábra: t-SNE vizualizáció K-Means klaszter-színezéssel"),
    ("tsne_anomalies.png", "5. ábra: t-SNE vizualizáció Isolation Forest anomáliákkal"),
    ("kmeans_metrics_comparison.png", "6. ábra: K-Means vs MiniBatchKMeans metrikák"),
    ("density_metrics_comparison.png", "7. ábra: DBSCAN vs HDBSCAN metrikák"),
    ("prob_hier_metrics_comparison.png", "8. ábra: GMM vs BIRCH metrikák"),
    ("master_algorithm_comparison.png", "9. ábra: Mester összehasonlítás — 6 algoritmus legjobb konfigurációja"),
]


def add_table(doc, headers: list[str], rows: list[list[str]], style: str = "Table Grid") -> None:
    table = doc.add_table(rows=1 + len(rows), cols=len(headers), style=style)
    for i, h in enumerate(headers):
        cell = table.rows[0].cells[i]
        cell.text = h
        for p in cell.paragraphs:
            for r in p.runs:
                r.bold = True
                r.font.size = Pt(10)
    for ri, row in enumerate(rows):
        for ci, val in enumerate(row):
            cell = table.rows[ri + 1].cells[ci]
            cell.text = val
            for p in cell.paragraphs:
                for r in p.runs:
                    r.font.size = Pt(10)


def add_image_with_caption(doc, img_path: str, caption: str, width_inches: float = 5.5) -> None:
    if Path(img_path).exists():
        doc.add_picture(img_path, width=Inches(width_inches))
        last_paragraph = doc.paragraphs[-1]
        last_paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p = doc.add_paragraph(caption)
        p.style = doc.styles["Normal"]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        for r in p.runs:
            r.italic = True
            r.font.size = Pt(10)


def build() -> None:
    doc = Document(str(TEMPLATE))

    # --- Clear template content (keep header/footer/tables 0-2 which are cover page) ---
    # We'll replace content by clearing all paragraphs after the cover and rewriting

    # First, update the cover page fields
    # Paragraph 3: "Óbudai Egyetem" (Title style) - keep
    # Paragraph 4: "Neumann János Informatikai Kar" - keep
    # Paragraph 5: "……………….. Intézet" - update
    # Paragraph 6: "SZAKDOLGOZAT vagy DIPLOMAMUNKA" - update
    # Paragraph 7: "FELADATLAP" - update
    # Paragraph 8-17: form fields - update

    for i, p in enumerate(doc.paragraphs):
        if i == 5:
            p.text = ""
        elif i == 6:
            for r in p.runs:
                r.text = ""
            p.runs[0].text = "KURZUS DOKUMENTÁCIÓ" if p.runs else ""
            if not p.runs:
                p.text = "KURZUS DOKUMENTÁCIÓ"
        elif i == 7:
            for r in p.runs:
                r.text = ""
            if p.runs:
                p.runs[0].text = COURSE.upper()
            else:
                p.text = COURSE.upper()
        elif i == 8:
            p.text = f"Szerzők:\t\t{AUTHORS}"
        elif i == 9:
            p.text = f"Félév:\t\t\t{SEMESTER}"
        elif i == 10:
            p.text = "A dolgozat címe:"
        elif i == 11:
            p.text = TITLE_HU
        elif i == 12:
            p.text = TITLE_EN
        elif i == 13:
            p.text = ""
        elif i == 14:
            p.text = ""
        elif i == 15:
            p.text = ""
        elif i == 16:
            p.text = ""
        elif i == 17:
            p.text = ""

    body = doc.element.body
    ns = {
        'mc': 'http://schemas.openxmlformats.org/markup-compatibility/2006',
        'w': 'http://schemas.openxmlformats.org/wordprocessingml/2006/main',
    }

    # Delete all paragraphs from index 13 onwards
    paras_to_remove = [doc.paragraphs[i]._element for i in range(13, len(doc.paragraphs))]
    for elem in paras_to_remove:
        body.remove(elem)

    # Delete template tables: table 1 (Gipsz Jakab/OE-NIK), table 2 (signature), and any beyond
    tables_to_remove = [doc.tables[ti]._element for ti in range(1, len(doc.tables))]
    for elem in tables_to_remove:
        body.remove(elem)

    # Remove leftover AlternateContent (textboxes from template)
    for ac in body.findall('.//mc:AlternateContent', ns):
        parent = ac.getparent()
        if parent is not None:
            parent.remove(ac)

    # Remove leftover SDT elements (old TOC)
    for sdt in list(body.findall('w:sdt', ns)):
        body.remove(sdt)

    doc.add_page_break()

    # === TABLE OF CONTENTS ===
    toc_heading = doc.add_paragraph("Tartalomjegyzék", style="Heading 1")
    # Insert a Word TOC field (updates with F9 in Word)
    from docx.oxml.ns import qn
    from docx.oxml import OxmlElement
    toc_para = doc.add_paragraph()
    run = toc_para.add_run()
    fldChar1 = OxmlElement('w:fldChar')
    fldChar1.set(qn('w:fldCharType'), 'begin')
    run._element.append(fldChar1)
    instrText = OxmlElement('w:instrText')
    instrText.set(qn('xml:space'), 'preserve')
    instrText.text = ' TOC \\o "1-3" \\h \\z \\u '
    run._element.append(instrText)
    fldChar2 = OxmlElement('w:fldChar')
    fldChar2.set(qn('w:fldCharType'), 'separate')
    run._element.append(fldChar2)
    toc_run = toc_para.add_run("(Frissítsd az F9 billentyűvel a Wordben)")
    toc_run.italic = True
    fldChar3 = OxmlElement('w:fldChar')
    fldChar3.set(qn('w:fldCharType'), 'end')
    toc_run._element.append(fldChar3)

    doc.add_page_break()

    # === ABSTRACT ===
    p = doc.add_paragraph("Absztrakt", style="Heading 1")
    doc.add_paragraph(
        "Jelen dokumentáció egy 38 161 Windows PE malware mintát tartalmazó adathalmaz "
        "felügyelet nélküli klaszterezési elemzését mutatja be. Az adatot az oktató a peinfo2.yara "
        "YARA szabállyal nyerte ki, és 10 numerikus PE header jellemzőt tartalmaz. Hat klaszterezési "
        "algoritmust (K-Means, MiniBatchKMeans, DBSCAN, HDBSCAN, GMM, BIRCH) hasonlítottunk össze "
        "54 konfigurációban, Silhouette Score, Davies-Bouldin Index és Calinski-Harabasz Index "
        "metrikák alapján. A BIRCH (n=4, threshold=1.5) érte el a legjobb nyers metrikákat "
        "(Silhouette=0.89, DBI=0.21), azonban kritikai elemzésünk kimutatta, hogy ez részben "
        "módszertani artefaktum. A K-Means K=3 a legmegbízhatóbb választás 100%-os lefedettséggel.",
        style="Normal"
    )

    doc.add_paragraph("Abstract", style="Heading 1")
    doc.add_paragraph(
        "This documentation presents an unsupervised clustering analysis of a dataset containing "
        "38,161 Windows PE malware samples. The data was extracted by the instructor using the "
        "peinfo2.yara YARA rule and contains 10 numeric PE header features. We compared six "
        "clustering algorithms (K-Means, MiniBatchKMeans, DBSCAN, HDBSCAN, GMM, BIRCH) across "
        "54 configurations using Silhouette Score, Davies-Bouldin Index, and Calinski-Harabasz Index. "
        "While BIRCH (n=4, threshold=1.5) achieved the best raw metrics (Silhouette=0.89, DBI=0.21), "
        "our critical analysis revealed this is partly a methodological artifact. K-Means with K=3 "
        "is the most reliable choice with 100% sample coverage.",
        style="Normal"
    )

    # === 1. BEVEZETÉS ===
    doc.add_page_break()
    doc.add_paragraph("Bevezetés", style="Heading 1")
    doc.add_paragraph(
        "A projekt célja Windows PE (Portable Executable) malware minták felügyelet nélküli "
        "klaszterezése (Unsupervised Clustering) YARA szabályokkal kinyert strukturális jellemzők "
        "alapján. A feladat 100%-ban unsupervised: az oktató nem adott osztálycímkéket (label-eket), "
        "így a cél a minták természetes csoportosulásainak feltárása és a klaszterezési algoritmusok "
        "összehasonlító benchmarkja.",
        style="Normal"
    )

    doc.add_paragraph("Szakmai háttér és motiváció", style="Heading 2")
    doc.add_paragraph(
        "A statikus Windows PE elemzés a modern kártevő-elemzés egyik alapvető módszere: "
        "a PE header struktúrából futtatás nélkül nyerhetők ki olyan jellemzők "
        "(szekciószám, entrópia, import-tábla mérete), amelyek a kártevő-családokra jellemző "
        "mintázatokat mutatnak. A YARA szabályalapú jellemzőkinyerés ipari szinten "
        "bevált megoldás: gyors, skálázható, és a minták végrehajtása nélkül "
        "alkalmazható, így biztonságos előszűrésre és triázsra egyaránt megfelel. "
        "A felügyelet nélküli klaszterezés különösen fontos zero-day és ismeretlen "
        "családú kártevők esetén, ahol címkézett adat nem áll rendelkezésre.",
        style="Normal"
    )

    doc.add_paragraph("Módszertani keret és kiértékelési metrikák", style="Heading 2")
    doc.add_paragraph(
        "A benchmarkban három eltérő klaszterezési paradigmát vizsgáltunk: "
        "(1) centroid-alapú algoritmusok (K-Means, MiniBatchKMeans), amelyek K darab "
        "középpont köré szervezik a mintákat; "
        "(2) sűrűség-alapú algoritmusok (DBSCAN, HDBSCAN), amelyek a sűrű régiókat "
        "klaszterekként, a ritka pontokat zajként azonosítják; "
        "(3) valószínűségi és hierarchikus algoritmusok (GMM, BIRCH), amelyek Gauss-eloszlás-"
        "keveréket, illetve a CF-fa (Clustering Feature Tree) hierarchiát használják.",
        style="Normal"
    )
    doc.add_paragraph(
        "A kiértékeléshez három belső validációs metrikát használtunk: "
        "a Silhouette Score a klaszteren belüli koherenciát és a klaszterek közötti "
        "szepariációt méri (−1-től +1-ig, magasabb a jobb); "
        "a Davies–Bouldin Index a klaszterek átlagátmérőjét és középpontjaik "
        "távolságát veti össze (alacsonyabb a jobb); "
        "a Calinski–Harabasz Index a klaszterek közötti és klaszteren belüli szórás "
        "arányát fejezi ki (magasabb a jobb).",
        style="Normal"
    )

    doc.add_paragraph("Adatforrás", style="Heading 2")
    doc.add_paragraph(
        "Az oktató a peinfo2.yara YARA szabályt futtatta közel 38 000 PE binárison. "
        "A nyers adat (data2.tgz) 38 161 fájl YARA kimenetét tartalmazza. A build_dataset.py "
        "szkript ezt alakítja struktúrált CSV formátumba (dataset_v2.csv: 38 161 sor, 10 numerikus "
        "feature + sha256 azonosító).",
        style="Normal"
    )

    doc.add_paragraph("Miért 100% Unsupervised?", style="Heading 2")
    doc.add_paragraph(
        "Az oktató a sha256 → label összerendelést nem adta meg, így klasszikus supervised "
        "tanulásra nincs lehetőség. Ez reális ipari szcenárió: egy SOC (Security Operations Center) "
        "környezetben gyakran ismeretlen mintákat kell csoportosítani viselkedési mintázatok alapján, "
        "mielőtt a malware elemzők manuálisan kategorizálnák őket.",
        style="Normal"
    )

    doc.add_paragraph("Csapat-munkamegosztás", style="Heading 2")
    doc.add_paragraph(
        "A benchmarkot háromfős csapatban végeztük. Minden tag ugyanazon a 10 feature-ön "
        "(és előkészítő pipeline-on) dolgozott, de különböző algoritmuscsaládokat vizsgált:",
        style="Normal"
    )
    add_table(doc,
        ["Tag (ABC)", "Algoritmusok", "Feladatkör"],
        [
            ["Éder Gyula",
             "DBSCAN, HDBSCAN",
             "Sűrűség-alapú algoritmusok — eps, min_samples, min_cluster_size "
             "paraméterezés és zajarány-elemzés"],
            ["Géczi Attila",
             "GMM, BIRCH",
             "Valószínűségi és hierarchikus algoritmusok — komponensszám, "
             "kovariancia-típus és threshold vizsgálat"],
            ["Szabados Jozef",
             "K-Means, MiniBatchKMeans",
             "Közös adatelőkészítő pipeline, EDA/t-SNE/Isolation Forest, "
             "centroid-alapú algoritmusok és közös kiértékelő keretrendszer"],
        ]
    )

    # === 2. FEATURE ENGINEERING ===
    doc.add_page_break()
    doc.add_paragraph("Feature Engineering", style="Heading 1")

    doc.add_paragraph("A 10 kiválasztott feature", style="Heading 2")
    doc.add_paragraph(
        "A feature-öket a PE header struktúrájából nyertük ki. Az első 8 közvetlenül a YARA "
        "kimenetből származik, a 9. és 10. derived (származtatott) jellemző:",
        style="Normal"
    )

    add_table(doc,
        ["#", "Feature", "Típus", "Leírás"],
        [
            ["1", "FileEntropy", "float", "Teljes fájl entrópiája — tömörítés/titkosítás jelző"],
            ["2", "FileSize", "int", "Fájlméret — malware család-specifikus"],
            ["3", "NumberOfSections", "int", "PE szekciók száma — sok → pakolt bináris"],
            ["4", "SizeOfCode", "int", "Kódszekció mérete — kód/adat arány"],
            ["5", "NumberOfImportedFunctions", "int", "Importált függvények — kevés → pakolt"],
            ["6", "ImportedDLLCount", "int", "Importált DLL-ek — funkcionalitás komplexitás"],
            ["7", "NumberOfResources", "int", "Erőforrások száma — sok → dropper/rejtés"],
            ["8", "DllCharacteristics", "int", "ASLR/DEP/NX bitmaszk"],
            ["9", "MaxSectionEntropy ★", "float", "Legmagasabb szekció-entrópia (derived)"],
            ["10", "ChecksumMismatch ★", "0/1", "PE checksum eltérés (derived)"],
        ]
    )

    doc.add_paragraph("")
    doc.add_paragraph(
        "A MaxSectionEntropy célzottabb jelzés a titkosított payloadokra, mint a fájlszintű entrópia. "
        "A ChecksumMismatch klasszikus módosítás-indikátor: a PE header checksum eltérése jelzi, "
        "hogy a fájlt módosították az eredeti fordítás után.",
        style="Normal"
    )

    # === 3. ADATELŐKÉSZÍTÉS ===
    doc.add_page_break()
    doc.add_paragraph("Adatelőkészítés", style="Heading 1")

    doc.add_paragraph("Hiányzó értékek kezelése", style="Heading 2")
    doc.add_paragraph(
        "A MaxSectionEntropy feature 538 NaN értéket tartalmazott (1.4%). Ezeket median "
        "imputálással pótoltuk (sklearn.impute.SimpleImputer, strategy='median'). "
        "A többi feature teljes lefedettségű.",
        style="Normal"
    )

    doc.add_paragraph("Normalizáció", style="Heading 2")
    doc.add_paragraph(
        "StandardScaler normalizálás (0 átlag, 1 szórás) minden feature-re. A klaszterezési "
        "algoritmusok euklideszi távolságon alapulnak — eltérő skálák (pl. FileSize: 0–100M vs. "
        "ChecksumMismatch: 0/1) torzítanák a távolságszámítást.",
        style="Normal"
    )

    doc.add_paragraph("Miért nem használtunk PCA-t?", style="Heading 2")
    doc.add_paragraph(
        "A PCA elemzés megmutatta, hogy 8 komponens kell a 90% variancia eléréséhez (91.6%), "
        "9 komponens a 95%-hoz (95.9%). Az első 2 komponens mindössze 35.25% varianciát fed le. "
        "A 10 feature viszonylag ortogonális, független információt hordoz — a dimenziócsökkentés "
        "minimális lenne (10 → 8-9), miközben az interpretálhatóság elveszne.",
        style="Normal"
    )

    # === 4. EDA ===
    doc.add_page_break()
    doc.add_paragraph("Exploratív adatelemzés és anomália-detekció", style="Heading 1")

    doc.add_paragraph("Korrelációs struktúra", style="Heading 2")
    add_image_with_caption(doc, "correlation_matrix.png", IMAGES[0][1])
    doc.add_paragraph(
        "Legfontosabb korrelációk: NumberOfSections ↔ ImportedDLLCount (0.50), "
        "NumberOfImportedFunctions ↔ ImportedDLLCount (0.49), "
        "FileEntropy ↔ MaxSectionEntropy (0.43). Nincs erős multikollinearitás.",
        style="Normal"
    )

    doc.add_paragraph("K-Means klaszter profil (K=3)", style="Heading 2")
    add_image_with_caption(doc, "elbow_plot.png", IMAGES[1][1])
    add_image_with_caption(doc, "pca_kmeans_clusters.png", IMAGES[2][1])

    add_table(doc,
        ["Klaszter", "Arány", "Jellemzés"],
        [
            ["Cluster 1", "71.1% (27 131)", "Tipikus malware – közepes méret, magas entrópia (6.92)"],
            ["Cluster 0", "28.2% (10 776)", "Alacsony entrópiájú – FileEntropy 4.85, kevés import"],
            ["Cluster 2", "0.7% (254)", "Komplex outlierek – 10.3x szekció, 28.3x erőforrás"],
        ]
    )

    doc.add_paragraph("t-SNE vizualizáció és Isolation Forest", style="Heading 2")
    add_image_with_caption(doc, "tsne_clusters.png", IMAGES[3][1])
    add_image_with_caption(doc, "tsne_anomalies.png", IMAGES[4][1])
    doc.add_paragraph(
        "A K-Means Cluster 2 minták 73.2%-a az Isolation Forest szerint is anomáliaként jelent meg. "
        "Az outlier szignál két független módszerrel megerősített.",
        style="Normal"
    )

    # === 5. BENCHMARK ===
    doc.add_page_break()
    doc.add_paragraph("Klaszterezési benchmark", style="Heading 1")

    doc.add_paragraph("Kísérleti elrendezés", style="Heading 2")
    doc.add_paragraph(
        "54 konfigurációt teszteltünk 6 algoritmussal: K-Means (9), MiniBatchKMeans (9), "
        "DBSCAN (8), HDBSCAN (4), GMM (12), BIRCH (12).",
        style="Normal"
    )

    doc.add_paragraph("Centroid-alapú algoritmusok", style="Heading 2")
    add_image_with_caption(doc, "kmeans_metrics_comparison.png", IMAGES[5][1])
    doc.add_paragraph(
        "A K-Means mindenhol jobb minőséget produkál, mint a MiniBatchKMeans. "
        "K=2 adja a legtisztább szétválást (Silhouette=0.37), K=9–10 finomabb tagolást "
        "mutat jobb DBI-vel. A MiniBatchKMeans 2–5× gyorsabb, de a 38K mintás adathalmazon "
        "nincs érdemi sebességelőny.",
        style="Normal"
    )

    doc.add_paragraph("Sűrűség-alapú algoritmusok", style="Heading 2")
    add_image_with_caption(doc, "density_metrics_comparison.png", IMAGES[6][1])
    doc.add_paragraph(
        "DBSCAN erősen paraméterfüggő: eps=0.5-nál 103 klasztert és 8.3% zajt talál, "
        "eps=2.0-nál 6 klasztert és <1.5% zajt. HDBSCAN min_cluster_size=150 → "
        "Silhouette 0.80, de 56.8% zajt dob el.",
        style="Normal"
    )

    doc.add_paragraph("Valószínűségi és hierarchikus algoritmusok", style="Heading 2")
    add_image_with_caption(doc, "prob_hier_metrics_comparison.png", IMAGES[7][1])
    doc.add_paragraph(
        "GMM 2 komponenses full covariance modell a legjobb: Silhouette 0.35. "
        "DBI konzisztensen magas (1.77–2.80). BIRCH n=4, threshold=1.5 → "
        "Silhouette 0.89, DBI 0.21 — mindkét metrikán abszolút győztes.",
        style="Normal"
    )

    # === 6. MESTER ÖSSZEHASONLÍTÁS ===
    doc.add_page_break()
    doc.add_paragraph("Összehasonlító eredmények", style="Heading 1")

    add_image_with_caption(doc, "master_algorithm_comparison.png", IMAGES[8][1])

    doc.add_paragraph(
        "Az alábbi táblázat a 6 algoritmus legjobb konfigurációját mutatja Silhouette Score alapján:",
        style="Normal"
    )

    add_table(doc,
        ["Algoritmus", "Paraméterek", "Klaszterek", "Silhouette", "DBI", "CHI", "Futásidő", "Zaj%"],
        [
            ["BIRCH", "n=4, thr=1.5", "4", "0.8946", "0.2136", "2 507", "0.78s", "—"],
            ["HDBSCAN", "mcs=150", "42", "0.7962", "0.3668", "27 503", "18.59s", "56.8%"],
            ["DBSCAN", "eps=2.0, ms=50", "6", "0.3731", "0.5168", "4 931", "20.68s", "1.3%"],
            ["KMeans", "K=2", "2", "0.3748", "1.5064", "4 421", "0.16s", "—"],
            ["GMM", "n=2, full", "2", "0.3457", "2.8041", "2 435", "1.16s", "—"],
            ["MiniBatchKMeans", "K=8", "8", "0.2715", "1.1823", "4 356", "0.04s", "—"],
        ]
    )

    # === 7. KRITIKAI ÉRTÉKELÉS ===
    doc.add_page_break()
    doc.add_paragraph("Kritikai értékelés", style="Heading 1")

    doc.add_paragraph("A Silhouette-paradoxon", style="Heading 2")
    doc.add_paragraph(
        "A nyers Silhouette Score alapján a BIRCH (0.89) és a HDBSCAN (0.80) messze felülmúlják "
        "a K-Means-t (0.37). Azonban ez nem jelenti automatikusan, hogy jobb klaszterezést végeznek.",
        style="Normal"
    )
    doc.add_paragraph(
        "BIRCH (threshold=1.5): A magas threshold agresszív előszűrést jelent. A CF-fa (Clustering "
        "Feature Tree) nagy sugarú csomópontokat épít. Az alacsony n_clusters (2–3) konfigurációknál "
        "egyetlen klasztert hoz létre, ami azt jelzi, hogy a thr=1.5 mellett az összes pont azonos "
        "környékbe esik.",
        style="Normal"
    )
    doc.add_paragraph(
        "HDBSCAN (min_cluster_size=150): 56.8% zajt dob el — a Silhouette/DBI/CHI metrikák "
        "kizárólag a maradék 43.2%-ra számítódnak. Ha csak a legsűrűbb magokat értékeljük, "
        "természetes, hogy a kohézió magas.",
        style="Normal"
    )
    doc.add_paragraph(
        "K-Means (K=2): 100% lefedettség – minden mintát besorol, egy pontot sem dob el. "
        "A 0.37-es Silhouette az összes 38 161 mintára vonatkozik. Ez a legfairebb benchmark.",
        style="Normal"
    )

    doc.add_paragraph("K-Means vs MiniBatchKMeans trade-off", style="Heading 2")
    add_table(doc,
        ["Szempont", "K-Means", "MiniBatchKMeans"],
        [
            ["Sebesség", "0.08–0.25s", "0.03–0.11s (2–5× gyorsabb)"],
            ["Silhouette (K=2)", "0.3748", "0.1645"],
            ["Konvergencia", "Globálisabb (n_init=10)", "Sztochasztikus mini-batch"],
            ["Skálázhatóság", "~38K mintánál gyors", "1M+ mintánál előnyös"],
        ]
    )

    doc.add_paragraph("SOC/malware triage ajánlás", style="Heading 2")
    doc.add_paragraph(
        "1. Első szűrés (triage): K-Means K=3 — gyors, determinisztikus, 100% lefedettség, "
        "interpretálható klaszter-profilokkal.",
        style="Normal"
    )
    doc.add_paragraph(
        "2. Anomália-jelölés: HDBSCAN min_cluster_size=150 párhuzamos futtatása — a zajként "
        "jelölt minták prioritásos manuális elemzésre kerülnek.",
        style="Normal"
    )
    doc.add_paragraph(
        "3. Finomhangolás: BIRCH n=4–6 a prefilterezett (nem-outlier) halmazon — gyors és "
        "jó szeparáció a főbb csoportok között.",
        style="Normal"
    )

    # === 8. REPRODUKÁLHATÓSÁG ===
    doc.add_page_break()
    doc.add_paragraph("Reprodukálhatóság", style="Heading 1")
    doc.add_paragraph(
        "Minden kísérlet determinisztikus (random_state=42, n_init=10 ahol releváns). "
        "A teljes pipeline újrafuttatása:",
        style="Normal"
    )
    doc.add_paragraph("pip install -r requirements.txt", style="List Paragraph")
    doc.add_paragraph("python experiment_kmeans.py", style="List Paragraph")
    doc.add_paragraph("python experiment_density.py", style="List Paragraph")
    doc.add_paragraph("python experiment_prob_hier.py", style="List Paragraph")
    doc.add_paragraph("python compare_all_models.py", style="List Paragraph")

    doc.save(str(OUTPUT))
    print(f"Saved: {OUTPUT}")
    print(f"  Paragraphs: {len(doc.paragraphs)}")
    print(f"  Tables: {len(doc.tables)}")


if __name__ == "__main__":
    build()
