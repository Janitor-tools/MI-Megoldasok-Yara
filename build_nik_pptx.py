"""Build the official NIK-branded 9-slide PPTX from the university template.

Reads: Beadandó/NIK_prezentacio_sablon_2025 (3).pptx (template)
Writes: Beadandó/MI_YARA_Malware_Clustering_Prezentacio.pptx
"""

from __future__ import annotations

import copy
from pathlib import Path

from lxml import etree
from pptx import Presentation
from pptx.util import Inches, Pt, Emu

TEMPLATE = Path("Beadandó/NIK_prezentacio_sablon_2025 (3).pptx")
OUTPUT = Path("Beadandó/MI_YARA_Malware_Clustering_Prezentacio.pptx")

TITLE = "Felügyelet nélküli gépi tanulási algoritmusok összehasonlítása\nWindows PE kártevők YARA-jellemzői alapján"
AUTHORS = "Éder Gyula, Géczi Attila, Szabados Jozef"
INSTITUTION = "Óbudai Egyetem, Neumann János Informatikai Kar"
COURSE = "MI-alapú megoldások a kibervédelemben (2026/27/1)"


def add_notes(slide, text: str) -> None:
    notes_slide = slide.notes_slide
    notes_slide.notes_text_frame.text = text


def clear_placeholder(ph) -> None:
    tf = ph.text_frame
    for p in tf.paragraphs:
        p.text = ""


def set_ph_text(ph, text: str, font_size: int | None = None, bold: bool = False) -> None:
    tf = ph.text_frame
    tf.paragraphs[0].text = text
    if font_size:
        tf.paragraphs[0].font.size = Pt(font_size)
    tf.paragraphs[0].font.bold = bold


def set_ph_multiline(ph, lines: list[tuple[str, int | None, bool]]) -> None:
    tf = ph.text_frame
    tf.word_wrap = True
    for i, (text, size, bold) in enumerate(lines):
        if i == 0:
            p = tf.paragraphs[0]
        else:
            p = tf.add_paragraph()
        p.text = text
        if size:
            p.font.size = Pt(size)
        p.font.bold = bold


def add_image_to_placeholder(slide, ph_idx: int, img_path: str) -> bool:
    if not Path(img_path).exists():
        return False
    ph = slide.placeholders[ph_idx]
    ph.insert_picture(img_path)
    return True


def add_image_free(slide, img_path: str, left, top, width, height) -> bool:
    if not Path(img_path).exists():
        return False
    slide.shapes.add_picture(img_path, left, top, width, height)
    return True


def get_layout(prs, name_fragment: str):
    for layout in prs.slide_layouts:
        if name_fragment in layout.name:
            return layout
    return None


def delete_all_slides(prs):
    while len(prs.slides) > 0:
        rId = prs.slides._sldIdLst[0].get(
            "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"
        )
        if rId is None:
            rId_attr = list(prs.slides._sldIdLst[0].attrib.keys())
            for a in rId_attr:
                if a.endswith("}id"):
                    rId = prs.slides._sldIdLst[0].get(a)
                    break
        prs.part.drop_rel(rId)
        elem = prs.slides._sldIdLst[0]
        prs.slides._sldIdLst.remove(elem)


def build() -> None:
    prs = Presentation(str(TEMPLATE))

    # Find layouts by index (names are cp1252-garbled but indices are stable)
    title_layout = prs.slide_layouts[0]       # Címdia
    content_layout = prs.slide_layouts[1]     # 1_1_tartalomrész (title + body + content + slide#)
    img_text_layout = prs.slide_layouts[21]   # 1_1 Tartalomrész képaláírással (title + picture + text)
    two_img_layout = prs.slide_layouts[29]    # 1_5 Kép képaláírással (2 pictures + text)
    full_img_layout = prs.slide_layouts[25]   # 1_1 Kép képaláírással (title + big picture)
    text_img_layout = prs.slide_layouts[31]   # 1_1 tartalom Kép képaláírással (title + picture + text body)
    closing_layout = prs.slide_layouts[37]    # Záródia

    # Delete sample slides
    delete_all_slides(prs)

    # === SLIDE 1: Címdia ===
    slide = prs.slides.add_slide(title_layout)
    slide.placeholders[0].text = TITLE
    slide.placeholders[13].text = COURSE
    slide.placeholders[14].text = AUTHORS
    slide.placeholders[15].text = INSTITUTION + "\n2026"
    add_notes(slide,
        "Üdvözlöm a hallgatóságot! A mai előadás témája a Windows PE malware minták "
        "felügyelet nélküli klaszterezése YARA szabályokkal kinyert feature-ök alapján. "
        "A projekt az Óbudai Egyetem MI Megoldások a Kibervédelemben kurzusán készült, "
        "háromfős csapatban. A bemutató során végigmegyünk az adathalmaztól a 6 algoritmus "
        "összehasonlításáig, és levonunk módszertani tanulságokat.")

    # === SLIDE 2: Feladat & Adathalmaz ===
    slide = prs.slides.add_slide(content_layout)
    slide.placeholders[0].text = "Feladat & Adathalmaz"
    set_ph_multiline(slide.placeholders[1], [
        ("Adatforrás: peinfo2.yara → 38 161 PE bináris | 100% Unsupervised — nincs label", None, True),
    ])
    set_ph_multiline(slide.placeholders[13], [
        ("• Oktató: YARA szabályok futtatása ~38 000 PE binárison", 14, False),
        ("• data2.tgz → build_dataset.py → dataset_v2.csv (10 feature + sha256)", 14, False),
        ("• 100% Unsupervised: nincs osztálycímke → klaszterezés", 14, False),
        ("• Reális SOC szcenárió: ismeretlen minták csoportosítása", 14, False),
        ("", 8, False),
        ("Csapat-felosztás (3 fő, azonos 10 feature):", 14, True),
        ("• Szabados Jozef — K-Means, MiniBatchKMeans + pipeline/EDA", 13, False),
        ("• Éder Gyula — DBSCAN, HDBSCAN", 13, False),
        ("• Géczi Attila — GMM, BIRCH", 13, False),
        ("", 8, False),
        ("Pipeline: Előkészítés → EDA → 6 algoritmus × 54 konfiguráció → összehasonlítás", 14, True),
    ])
    add_notes(slide,
        "Az adatot az oktatónk szolgáltatta: a peinfo2.yara szabályt futtatta közel 38 ezer "
        "Windows PE binárison. Mi ebből a nyers kimenetből építettünk egy tiszta, 10 feature-ös "
        "CSV-t. A projekt teljes egészében felügyelet nélküli, azaz nincs címkézett adat — ez "
        "megfelel egy valós SOC környezetnek, ahol ismeretlen mintákat kell előcsoportosítani. "
        "Összesen 6 algoritmust, 54 konfigurációt teszteltünk.")

    # === SLIDE 3: Feature Engineering ===
    slide = prs.slides.add_slide(content_layout)
    slide.placeholders[0].text = "Feature Engineering — 10 PE jellemző"
    set_ph_multiline(slide.placeholders[1], [
        ("10 numerikus feature a PE header struktúrájából (2 derived ★-gal jelölve)", None, True),
    ])
    set_ph_multiline(slide.placeholders[13], [
        ("1. FileEntropy — fájl entrópia (tömörítés/titkosítás jelző)", 13, False),
        ("2. FileSize — fájlméret (malware család-specifikus)", 13, False),
        ("3. NumberOfSections — PE szekciók (sok → pakolt bináris)", 13, False),
        ("4. SizeOfCode — kódszekció mérete", 13, False),
        ("5. NumberOfImportedFunctions — import count (kevés → pakolt)", 13, False),
        ("6. ImportedDLLCount — DLL-ek száma", 13, False),
        ("7. NumberOfResources — erőforrások (sok → dropper)", 13, False),
        ("8. DllCharacteristics — ASLR/DEP/NX bitmaszk", 13, False),
        ("9. MaxSectionEntropy ★ — legmagasabb szekció-entrópia (derived)", 13, True),
        ("10. ChecksumMismatch ★ — PE checksum eltérés (derived, 0/1)", 13, True),
        ("", 8, False),
        ("Előkészítés: median imputálás (538 NaN) + StandardScaler | PCA: 8 komp. → 90% → nem csökkentünk", 12, False),
    ])
    add_notes(slide,
        "A 10 feature-t a PE header struktúrájából nyertük ki. Az első 8 közvetlenül a YARA "
        "kimenetből jön, a 9-es és 10-es derived: a MaxSectionEntropy célzottabb jelzés a "
        "titkosított payloadokra, a ChecksumMismatch klasszikus módosítás-indikátor. "
        "A MaxSectionEntropy-nek 538 hiányzó értéke volt, mediánnal pótoltuk. StandardScaler-rel "
        "normalizáltunk. A PCA elemzés megmutatta, hogy 8 komponens kell a 90% varianciához — "
        "nincs domináns főkomponens, a 10 feature független információt hordoz, nem csökkentünk dimenziót.")

    # === SLIDE 4: EDA & Korreláció (image + text) ===
    slide = prs.slides.add_slide(text_img_layout)
    slide.placeholders[0].text = "EDA & Korrelációs struktúra"
    add_image_to_placeholder(slide, 1, "correlation_matrix.png")
    set_ph_multiline(slide.placeholders[2], [
        ("Fő korrelációk:", 14, True),
        ("• NumSections ↔ DLLCount: 0.50", 13, False),
        ("• ImportedFunc ↔ DLLCount: 0.49", 13, False),
        ("• FileEntropy ↔ MaxSecEnt: 0.43", 13, False),
        ("", 8, False),
        ("Nincs erős multikollinearitás!", 14, True),
        ("→ Mind a 10 feature független", 12, False),
        ("", 8, False),
        ("PCA elemzés:", 14, True),
        ("• 90% variancia: 8 komponens", 13, False),
        ("• PC1+PC2: csak 35.25%", 13, False),
        ("→ Dimenziócsökkentés nem indokolt", 12, False),
    ])
    add_notes(slide,
        "A korrelációs mátrix azt mutatja, hogy a legerősebb kapcsolat a NumberOfSections és az "
        "ImportedDLLCount között van, fél-es értékkel. A PCA elemzés feltárta, hogy 8 komponens "
        "kell a 90%-os variancia eléréséhez — a feature-ök viszonylag ortogonálisak. Ezért a "
        "klaszterezést az eredeti 10 skálázott feature-en végeztük, PCA nélkül.")

    # === SLIDE 5: t-SNE & Anomáliák (2 images + text) ===
    slide = prs.slides.add_slide(two_img_layout)
    add_image_to_placeholder(slide, 14, "tsne_clusters.png")
    add_image_to_placeholder(slide, 1, "tsne_anomalies.png")
    set_ph_multiline(slide.placeholders[13], [
        ("Nem-lineáris struktúra & Anomáliák — K-Means Cluster 2 minták 73.2%-a IF anomália is!", None, True),
    ])
    add_notes(slide,
        "A bal oldali ábra a t-SNE 2D vetülete K-Means klaszter-színezéssel, a jobb oldali "
        "ugyanez Isolation Forest anomália-jelöléssel. A kulcs megállapítás: a K-Means által "
        "talált Cluster 2 outlierek 73.2%-a az Isolation Forest szerint is anomália. "
        "Ez azt jelenti, hogy az outlier szignál két független módszerrel megerősített. "
        "Ezek a minták jellemzően 10x annyi szekciót, 28x annyi erőforrást tartalmaznak.")

    # === SLIDE 6: K-Means benchmark (image + text) ===
    slide = prs.slides.add_slide(text_img_layout)
    slide.placeholders[0].text = "Centroid-alapú: K-Means vs MiniBatchKMeans (Szabados Jozef)"
    add_image_to_placeholder(slide, 1, "kmeans_metrics_comparison.png")
    set_ph_multiline(slide.placeholders[2], [
        ("K-Means győz minőségben:", 14, True),
        ("• K=2: Silhouette 0.3748", 13, False),
        ("• K=10: DBI 0.7909", 13, False),
        ("", 6, False),
        ("MiniBatchKMeans → sebesség:", 14, True),
        ("• 2–5× gyorsabb, de gyengébb", 13, False),
        ("", 6, False),
        ("Trade-off:", 14, True),
        ("• 38K mintánál nincs érdemi", 13, False),
        ("  sebességelőny (<0.3s)", 12, False),
        ("• 1M+ mintánál lenne indokolt", 12, False),
    ])
    add_notes(slide,
        "A K-Means és MiniBatchKMeans összehasonlítása K=2-től 10-ig. A K-Means mindenhol "
        "jobb minőséget produkál. A MiniBatchKMeans 2–5-ször gyorsabb, de a 38 ezer mintás "
        "adathalmazon a teljes K-Means is 0.3 másodperc alatt fut. Millió feletti mintaszámnál "
        "lenne indokolt a MiniBatch használata.")

    # === SLIDE 7: Density, Probabilistic, Hierarchical ===
    slide = prs.slides.add_slide(content_layout)
    slide.placeholders[0].text = "Sűrűség-, valószínűségi és hierarchikus modellek"
    set_ph_multiline(slide.placeholders[1], [
        ("Éder Gyula — DBSCAN/HDBSCAN  |  Géczi Attila — GMM/BIRCH  (36 konfiguráció)", None, True),
    ])
    set_ph_multiline(slide.placeholders[13], [
        ("DBSCAN — erősen paraméterfüggő", 15, True),
        ("  Legjobb: eps=2.0, ms=50 → Sil=0.37, 6 klaszter, 1.3% zaj", 13, False),
        ("", 6, False),
        ("HDBSCAN — kiváló Silhouette, DE: 56.8% zajt dob el!", 15, True),
        ("  min_cluster_size=150 → Sil=0.80, DBI=0.37, 42 klaszter", 13, False),
        ("", 6, False),
        ("GMM (Gaussian Mixture) — Gauss-feltételezés nem illik tökéletesen", 15, True),
        ("  n=2, full cov → Sil=0.35, DBI=2.80 (leggyengébb DBI)", 13, False),
        ("", 6, False),
        ("BIRCH — mindkét metrikán abszolút győztes!", 15, True),
        ("  n=4, thr=1.5 → Sil=0.89, DBI=0.21 (de agresszív előszűrés!)", 13, False),
    ])
    add_notes(slide,
        "Itt a másik 4 algoritmust mutatom be. A DBSCAN erősen paraméterfüggő: eps=0.5-nál "
        "103 klasztert talál, eps=2.0-nál viszont 6-ot. Az HDBSCAN kiváló Silhouette-et ér el, "
        "de a minták 57%-át zajnak minősíti. A GMM a leggyengébb — a Gauss-feltételezés nem illik "
        "a PE feature-ök eloszlására. A BIRCH a nyers számok alapján nyer, de a magas threshold "
        "agresszív előszűrést jelent.")

    # === SLIDE 8: Master comparison (image + text) ===
    slide = prs.slides.add_slide(text_img_layout)
    slide.placeholders[0].text = "Mester összehasonlítás — 54 konfiguráció"
    add_image_to_placeholder(slide, 1, "master_algorithm_comparison.png")
    set_ph_multiline(slide.placeholders[2], [
        ("Legjobb / algoritmus:", 14, True),
        ("", 4, False),
        ("BIRCH    0.895 / 0.21", 12, True),
        ("HDBSCAN  0.796 / 0.37", 12, False),
        ("KMeans   0.375 / 1.51", 12, False),
        ("DBSCAN   0.373 / 0.52", 12, False),
        ("GMM      0.346 / 2.80", 12, False),
        ("MiniBatch 0.272 / 1.18", 12, False),
        ("", 6, False),
        ("(Silhouette↑ / DBI↓)", 11, False),
    ])
    add_notes(slide,
        "Az összefoglaló ábra a 6 algoritmus legjobb konfigurációját mutatja egymás mellett. "
        "A BIRCH nyer mindkét fő metrikán, de a következő dián megmutatom, miért kell óvatosan "
        "értelmezni. A KMeans K=2 adja a legfairebb benchmarkot, mert minden mintát beosztja.")

    # === SLIDE 9: Conclusions (záródia) ===
    slide = prs.slides.add_slide(content_layout)
    slide.placeholders[0].text = "Módszertani tanulságok & Konklúzió"
    set_ph_multiline(slide.placeholders[1], [
        ("A Silhouette-paradoxon + SOC ajánlás", None, True),
    ])
    set_ph_multiline(slide.placeholders[13], [
        ("A Silhouette-paradoxon:", 15, True),
        ("• BIRCH thr=1.5: agresszív CF-fa előszűrés → alacsony K-nál 1 klasztert hoz létre", 13, False),
        ("• HDBSCAN: 57% zaj eldobása → csak a legsűrűbb magokat értékeli", 13, False),
        ("• K-Means: 100% lefedettség, fair benchmark → alacsonyabb, de VALÓS Silhouette", 13, False),
        ("→ Metrikák NEM összehasonlíthatók különböző lefedettségű algoritmusok között!", 13, True),
        ("", 8, False),
        ("Ajánlás SOC / malware triage-hoz:", 15, True),
        ("1. Első szűrés: K-Means K=3 — gyors, determinisztikus, 100% lefedett", 13, False),
        ("2. Anomália-jelölés: HDBSCAN — a zaj-minták prioritásos elemzésre", 13, False),
        ("3. Finomhangolás: BIRCH n=4–6 — prefilterezett halmazon gyors szeparáció", 13, False),
        ("", 10, False),
        ("Köszönjük a figyelmet!", 18, True),
    ])
    add_notes(slide,
        "A legfontosabb tanulság: a nyers Silhouette Score nem összehasonlítható különböző "
        "lefedettségű algoritmusok között. A BIRCH és HDBSCAN kiugró értékei módszertani "
        "artefaktumok. A K-Means K=3 a legfairebb benchmark és a gyakorlatban a leghasználhatóbb: "
        "gyors, determinisztikus, 100% lefedettséget ad. Éles SOC környezetben: K-Means az "
        "előszűrésre, HDBSCAN az anomália-jelölésre, BIRCH a finomhangolásra. Köszönjük a figyelmet!")

    prs.save(str(OUTPUT))
    print(f"Saved: {OUTPUT} ({len(prs.slides)} slides)")


if __name__ == "__main__":
    build()
