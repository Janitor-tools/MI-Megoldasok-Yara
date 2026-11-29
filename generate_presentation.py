"""Generate a 9-slide Hungarian PPTX presentation for the YARA malware clustering project.

Output: YARA_Malware_Clustering.pptx
"""

from __future__ import annotations

from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt, Emu

PPTX_PATH = Path("YARA_Malware_Clustering.pptx")

BG_COLOR = RGBColor(0x1A, 0x1A, 0x2E)
ACCENT = RGBColor(0x00, 0xD4, 0xFF)
TEXT_WHITE = RGBColor(0xE8, 0xE8, 0xE8)
TEXT_LIGHT = RGBColor(0xB0, 0xB0, 0xB0)
HIGHLIGHT = RGBColor(0x00, 0xFF, 0x88)

SLIDE_WIDTH = Inches(13.333)
SLIDE_HEIGHT = Inches(7.5)


def set_slide_bg(slide, color: RGBColor) -> None:
    bg = slide.background
    fill = bg.fill
    fill.solid()
    fill.fore_color.rgb = color


def add_text_box(
    slide,
    left,
    top,
    width,
    height,
    text: str,
    font_size: int = 18,
    color: RGBColor = TEXT_WHITE,
    bold: bool = False,
    alignment=PP_ALIGN.LEFT,
) -> None:
    txBox = slide.shapes.add_textbox(left, top, width, height)
    tf = txBox.text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.text = text
    p.font.size = Pt(font_size)
    p.font.color.rgb = color
    p.font.bold = bold
    p.alignment = alignment


def add_multiline(
    slide,
    left,
    top,
    width,
    height,
    lines: list[tuple[str, int, RGBColor, bool]],
    alignment=PP_ALIGN.LEFT,
    line_spacing: float | None = None,
) -> None:
    txBox = slide.shapes.add_textbox(left, top, width, height)
    tf = txBox.text_frame
    tf.word_wrap = True
    for i, (text, size, color, bold) in enumerate(lines):
        if i == 0:
            p = tf.paragraphs[0]
        else:
            p = tf.add_paragraph()
        p.text = text
        p.font.size = Pt(size)
        p.font.color.rgb = color
        p.font.bold = bold
        p.alignment = alignment
        if line_spacing:
            p.space_after = Pt(line_spacing)


def add_image_safe(slide, img_path: str, left, top, width, height) -> bool:
    if Path(img_path).exists():
        slide.shapes.add_picture(img_path, left, top, width, height)
        return True
    return False


def add_notes(slide, text: str) -> None:
    notes_slide = slide.notes_slide
    notes_slide.notes_text_frame.text = text


def build_presentation() -> None:
    prs = Presentation()
    prs.slide_width = SLIDE_WIDTH
    prs.slide_height = SLIDE_HEIGHT
    blank_layout = prs.slide_layouts[6]

    # === SLIDE 1: Title ===
    slide = prs.slides.add_slide(blank_layout)
    set_slide_bg(slide, BG_COLOR)
    add_multiline(slide, Inches(1.5), Inches(1.5), Inches(10), Inches(5), [
        ("MI Megoldások a Kibervédelemben", 40, ACCENT, True),
        ("", 12, TEXT_WHITE, False),
        ("Unsupervised Malware Clustering", 28, TEXT_WHITE, False),
        ("YARA-alapú PE feature-ök klaszterezése", 22, TEXT_LIGHT, False),
        ("", 16, TEXT_WHITE, False),
        ("Óbudai Egyetem — 2026/27/1. félév", 18, TEXT_LIGHT, False),
        ("", 12, TEXT_WHITE, False),
        ("Csapat: Szabados József  •  Éder Gyula  •  Attila", 20, TEXT_WHITE, True),
    ], alignment=PP_ALIGN.CENTER)
    add_notes(slide,
        "Üdvözlöm a hallgatóságot! A mai előadás témája a Windows PE malware minták "
        "felügyelet nélküli klaszterezése YARA szabályokkal kinyert feature-ök alapján. "
        "A projekt az Óbudai Egyetem MI Megoldások a Kibervédelemben kurzusán készült, "
        "háromfős csapatban. A bemutató során végigmegyünk az adathalmaztól a 6 algoritmus "
        "összehasonlításáig, és levonunk módszertani tanulságokat."
    )

    # === SLIDE 2: Task & Dataset ===
    slide = prs.slides.add_slide(blank_layout)
    set_slide_bg(slide, BG_COLOR)
    add_text_box(slide, Inches(0.8), Inches(0.4), Inches(10), Inches(0.8),
                 "Feladat & Adathalmaz", 32, ACCENT, True)
    add_multiline(slide, Inches(0.8), Inches(1.4), Inches(5.5), Inches(5.5), [
        ("Adatforrás", 22, HIGHLIGHT, True),
        ("• Oktató: peinfo2.yara → 38 161 PE bináris", 17, TEXT_WHITE, False),
        ("• data2.tgz kimenet → build_dataset.py → CSV", 17, TEXT_WHITE, False),
        ("• 10 numerikus feature + sha256 azonosító", 17, TEXT_WHITE, False),
        ("", 10, TEXT_WHITE, False),
        ("100% Unsupervised — Miért?", 22, HIGHLIGHT, True),
        ("• Nincs label (osztálycímke) az oktatótól", 17, TEXT_WHITE, False),
        ("• Reális SOC szcenárió: ismeretlen minták", 17, TEXT_WHITE, False),
        ("  csoportosítása elemzés előtt", 17, TEXT_WHITE, False),
        ("", 10, TEXT_WHITE, False),
        ("Pipeline áttekintés", 22, HIGHLIGHT, True),
        ("• Előkészítés → EDA → 6 algoritmus benchmark", 17, TEXT_WHITE, False),
        ("• 54 konfiguráció → összehasonlító elemzés", 17, TEXT_WHITE, False),
    ])
    add_multiline(slide, Inches(7), Inches(1.4), Inches(5.5), Inches(5.5), [
        ("Kulcs számok", 22, HIGHLIGHT, True),
        ("", 8, TEXT_WHITE, False),
        ("38 161", 44, ACCENT, True),
        ("PE minta", 18, TEXT_LIGHT, False),
        ("", 8, TEXT_WHITE, False),
        ("10", 44, ACCENT, True),
        ("numerikus feature", 18, TEXT_LIGHT, False),
        ("", 8, TEXT_WHITE, False),
        ("6", 44, ACCENT, True),
        ("klaszterezési algoritmus", 18, TEXT_LIGHT, False),
        ("", 8, TEXT_WHITE, False),
        ("54", 44, ACCENT, True),
        ("tesztelt konfiguráció", 18, TEXT_LIGHT, False),
    ], alignment=PP_ALIGN.CENTER)
    add_notes(slide,
        "Az adatot az oktatónk szolgáltatta: a peinfo2.yara szabályt futtatta közel 38 ezer "
        "Windows PE binárison. Mi ebből a nyers kimenetből építettünk egy tiszta, 10 feature-ös "
        "CSV-t a build_dataset.py-vel. A projekt teljes egészében felügyelet nélküli, azaz nincs "
        "címkézett adat — ez megfelel egy valós SOC környezetnek, ahol ismeretlen mintákat kell "
        "előcsoportosítani. Összesen 6 algoritmust, 54 konfigurációt teszteltünk."
    )

    # === SLIDE 3: Feature Engineering ===
    slide = prs.slides.add_slide(blank_layout)
    set_slide_bg(slide, BG_COLOR)
    add_text_box(slide, Inches(0.8), Inches(0.4), Inches(10), Inches(0.8),
                 "Feature Engineering — 10 PE jellemző", 32, ACCENT, True)
    features = [
        ("1. FileEntropy", "Fájl entrópia — tömörítés/titkosítás jelző"),
        ("2. FileSize", "Fájlméret — malware család-specifikus"),
        ("3. NumberOfSections", "PE szekciók — sok → pakolt bináris"),
        ("4. SizeOfCode", "Kódszekció mérete — kód/adat arány"),
        ("5. NumberOfImportedFunctions", "Import count — kevés → pakolt"),
        ("6. ImportedDLLCount", "DLL-ek — funkcionalitás komplexitás"),
        ("7. NumberOfResources", "Erőforrások — sok → dropper/rejtés"),
        ("8. DllCharacteristics", "ASLR/DEP/NX bitmaszk"),
        ("9. MaxSectionEntropy ★", "Legmagasabb szekció-entrópia (derived)"),
        ("10. ChecksumMismatch ★", "Checksum eltérés (derived, 0/1)"),
    ]
    for i, (name, desc) in enumerate(features):
        y = Inches(1.4) + Inches(i * 0.55)
        color = HIGHLIGHT if "★" in name else TEXT_WHITE
        add_text_box(slide, Inches(0.8), y, Inches(4), Inches(0.5),
                     name, 16, color, True)
        add_text_box(slide, Inches(5), y, Inches(7.5), Inches(0.5),
                     desc, 15, TEXT_LIGHT, False)
    add_notes(slide,
        "A 10 feature-t a PE header struktúrájából nyertük ki. Az első 8 közvetlenül a YARA "
        "kimenetből jön, a 9-es és 10-es derived: a MaxSectionEntropy a legmagasabb szekció-entrópia, "
        "ami célzottabb, mint a fájlszintű. A ChecksumMismatch jelzi, ha a PE header checksum nem "
        "stimmel — klasszikus módosítás-indikátor. A csillaggal jelölt feature-öket mi származtattuk. "
        "Az Imphash-t kihagytuk, mert stringes, és a 10 numerikus feature keretbe nem illeszkedett."
    )

    # === SLIDE 4: EDA & Correlation ===
    slide = prs.slides.add_slide(blank_layout)
    set_slide_bg(slide, BG_COLOR)
    add_text_box(slide, Inches(0.8), Inches(0.4), Inches(10), Inches(0.8),
                 "EDA & Korreláció", 32, ACCENT, True)
    add_image_safe(slide, "correlation_matrix.png",
                   Inches(0.5), Inches(1.4), Inches(6), Inches(5.5))
    add_multiline(slide, Inches(7), Inches(1.4), Inches(5.8), Inches(5.5), [
        ("Fő megállapítások", 22, HIGHLIGHT, True),
        ("", 8, TEXT_WHITE, False),
        ("• NumSections ↔ DLLCount: 0.50", 17, TEXT_WHITE, False),
        ("• ImportedFunctions ↔ DLLCount: 0.49", 17, TEXT_WHITE, False),
        ("• FileEntropy ↔ MaxSectionEntropy: 0.43", 17, TEXT_WHITE, False),
        ("", 10, TEXT_WHITE, False),
        ("Nincs erős multikollinearitás!", 18, HIGHLIGHT, True),
        ("→ Mind a 10 feature független információt hordoz", 16, TEXT_LIGHT, False),
        ("", 10, TEXT_WHITE, False),
        ("PCA elemzés", 22, HIGHLIGHT, True),
        ("• 90% variancia: 8 komponens (91.6%)", 17, TEXT_WHITE, False),
        ("• 95% variancia: 9 komponens (95.9%)", 17, TEXT_WHITE, False),
        ("• PC1+PC2: csak 35.25%", 17, TEXT_WHITE, False),
        ("→ Dimenziócsökkentés nem indokolt", 16, TEXT_LIGHT, False),
    ])
    add_notes(slide,
        "A korrelációs mátrix azt mutatja, hogy a legerősebb kapcsolat a NumberOfSections és az "
        "ImportedDLLCount között van, 0.50-es értékkel. Ez logikus: komplex binárisok jellemzően "
        "több DLL-t használnak. A PCA elemzés feltárta, hogy 8 komponens kell a 90%-os variancia "
        "eléréséhez — a feature-ök viszonylag ortogonálisak, nincs domináns főkomponens. Ezért a "
        "klaszterezést az eredeti 10 skálázott feature-en végeztük, PCA nélkül."
    )

    # === SLIDE 5: t-SNE & Anomalies ===
    slide = prs.slides.add_slide(blank_layout)
    set_slide_bg(slide, BG_COLOR)
    add_text_box(slide, Inches(0.8), Inches(0.4), Inches(10), Inches(0.8),
                 "Nem-lineáris struktúra & Anomáliák", 32, ACCENT, True)
    add_image_safe(slide, "tsne_clusters.png",
                   Inches(0.3), Inches(1.5), Inches(6), Inches(5.2))
    add_image_safe(slide, "tsne_anomalies.png",
                   Inches(6.6), Inches(1.5), Inches(6), Inches(5.2))
    add_text_box(slide, Inches(0.3), Inches(6.8), Inches(12.5), Inches(0.6),
                 "K-Means Cluster 2 minták 73.2%-a Isolation Forest anomália is "
                 "→ outlier szignál két független módszerrel megerősítve",
                 16, HIGHLIGHT, True, PP_ALIGN.CENTER)
    add_notes(slide,
        "A bal oldali ábra a t-SNE 2D vetülete K-Means klaszter-színezéssel, a jobb oldali "
        "ugyanez Isolation Forest anomália-jelöléssel. A kulcs megállapítás: a K-Means által "
        "talált Cluster 2 outlierek 73.2%-a az Isolation Forest szerint is anomáliaként jelent meg. "
        "Ez azt jelenti, hogy az outlier szignál két független módszerrel megerősített — nem pusztán "
        "a K-Means artefaktuma. Ezek a minták jellemzően 10x annyi szekciót, 28x annyi erőforrást "
        "tartalmaznak, valószínűleg erősen pakolt vagy obfuszkált binárisok."
    )

    # === SLIDE 6: K-Means benchmark ===
    slide = prs.slides.add_slide(blank_layout)
    set_slide_bg(slide, BG_COLOR)
    add_text_box(slide, Inches(0.8), Inches(0.4), Inches(10), Inches(0.8),
                 "Centroid-alapú benchmark: K-Means vs MiniBatchKMeans", 30, ACCENT, True)
    add_image_safe(slide, "kmeans_metrics_comparison.png",
                   Inches(0.3), Inches(1.5), Inches(7.5), Inches(5))
    add_multiline(slide, Inches(8.2), Inches(1.5), Inches(4.8), Inches(5.5), [
        ("K-Means győz minőségben", 20, HIGHLIGHT, True),
        ("• K=2: Silhouette 0.3748", 16, TEXT_WHITE, False),
        ("• K=10: DBI 0.7909 (legjobb)", 16, TEXT_WHITE, False),
        ("", 8, TEXT_WHITE, False),
        ("MiniBatchKMeans → sebesség", 20, HIGHLIGHT, True),
        ("• 2–5× gyorsabb", 16, TEXT_WHITE, False),
        ("• De gyengébb Silhouette végig", 16, TEXT_WHITE, False),
        ("", 8, TEXT_WHITE, False),
        ("Trade-off", 20, HIGHLIGHT, True),
        ("• 38K mintánál nincs érdemi", 16, TEXT_WHITE, False),
        ("  sebességelőny (<0.3s vs <0.1s)", 16, TEXT_LIGHT, False),
        ("• 1M+ mintánál lenne indokolt", 16, TEXT_LIGHT, False),
    ])
    add_notes(slide,
        "A K-Means és MiniBatchKMeans összehasonlítása K=2-től 10-ig. A K-Means mindenhol "
        "jobb minőséget produkál — a Silhouette K=2-nél 0.37, míg a MiniBatch ugyanott csak 0.16. "
        "A MiniBatchKMeans 2–5-ször gyorsabb, de a 38 ezer mintás adathalmazon a teljes K-Means is "
        "0.3 másodperc alatt fut, tehát a sebességelőny irreleváns. Millió feletti mintaszámnál lenne "
        "indokolt a MiniBatch használata."
    )

    # === SLIDE 7: Density, Probabilistic, Hierarchical ===
    slide = prs.slides.add_slide(blank_layout)
    set_slide_bg(slide, BG_COLOR)
    add_text_box(slide, Inches(0.8), Inches(0.4), Inches(10), Inches(0.8),
                 "Sűrűség-, valószínűségi és hierarchikus modellek", 30, ACCENT, True)
    add_multiline(slide, Inches(0.8), Inches(1.5), Inches(5.8), Inches(2.5), [
        ("DBSCAN", 22, HIGHLIGHT, True),
        ("• Erősen paraméterfüggő (eps, min_samples)", 16, TEXT_WHITE, False),
        ("• Legjobb: eps=2.0, ms=50 → Sil=0.37, 6 klaszter", 16, TEXT_WHITE, False),
        ("• Zajarány: 1.3% (alacsony, fair benchmark)", 16, TEXT_WHITE, False),
    ])
    add_multiline(slide, Inches(7), Inches(1.5), Inches(5.8), Inches(2.5), [
        ("HDBSCAN", 22, HIGHLIGHT, True),
        ("• min_cluster_size=150 → Sil=0.80", 16, TEXT_WHITE, False),
        ("• DE: 56.8% zajt dob el!", 16, RGBColor(0xFF, 0x66, 0x66), True),
        ("• 42 kis, kompakt klaszter a sűrű magokból", 16, TEXT_WHITE, False),
    ])
    add_multiline(slide, Inches(0.8), Inches(4.2), Inches(5.8), Inches(2.5), [
        ("GMM (Gaussian Mixture)", 22, HIGHLIGHT, True),
        ("• n=2, full cov → Sil=0.35 (legjobb GMM)", 16, TEXT_WHITE, False),
        ("• DBI konzisztensen magas (1.77–2.80)", 16, TEXT_WHITE, False),
        ("• Gauss-feltételezés nem illik tökéletesen", 16, TEXT_WHITE, False),
    ])
    add_multiline(slide, Inches(7), Inches(4.2), Inches(5.8), Inches(2.5), [
        ("BIRCH", 22, HIGHLIGHT, True),
        ("• n=4, thr=1.5 → Sil=0.89, DBI=0.21", 16, TEXT_WHITE, False),
        ("• Mindkét metrikán abszolút győztes!", 16, HIGHLIGHT, True),
        ("• De: thr=1.5 aggresszív előszűrés", 16, RGBColor(0xFF, 0x66, 0x66), False),
    ])
    add_notes(slide,
        "Itt a másik 4 algoritmust mutatom be. A DBSCAN erősen paraméterfüggő: eps=0.5-nál 103 "
        "klasztert talál 8% zajjal, eps=2.0-nál viszont 6 klasztert és csak 1.3% zajt. Az HDBSCAN "
        "kiváló Silhouette-et ér el, de figyelem: a minták 57%-át zajnak minősíti és eldobja. A GMM "
        "a leggyengébb az összehasonlításban — a Gauss-feltételezés nem illik a PE feature-ök "
        "eloszlására. A BIRCH a nyers számok alapján nyer, de a magas threshold aggresszív előszűrést "
        "jelent, amit a kritikai értékelésben részletezünk."
    )

    # === SLIDE 8: Master comparison ===
    slide = prs.slides.add_slide(blank_layout)
    set_slide_bg(slide, BG_COLOR)
    add_text_box(slide, Inches(0.8), Inches(0.4), Inches(10), Inches(0.8),
                 "Mester összehasonlítás — 6 algoritmus, 54 konfiguráció", 30, ACCENT, True)
    add_image_safe(slide, "master_algorithm_comparison.png",
                   Inches(0.3), Inches(1.3), Inches(8.5), Inches(5.5))

    table_lines = [
        ("Legjobb konfiguráció / algoritmus", 18, HIGHLIGHT, True),
        ("", 6, TEXT_WHITE, False),
        ("Algo          Sil     DBI     Klaszter", 14, TEXT_LIGHT, False),
        ("BIRCH         0.895   0.214   4", 14, TEXT_WHITE, True),
        ("HDBSCAN       0.796   0.367   42 (57% zaj!)", 14, TEXT_WHITE, False),
        ("KMeans        0.375   1.506   2", 14, TEXT_WHITE, False),
        ("DBSCAN        0.373   0.517   6", 14, TEXT_WHITE, False),
        ("GMM           0.346   2.804   2", 14, TEXT_WHITE, False),
        ("MiniBatch     0.272   1.182   8", 14, TEXT_WHITE, False),
    ]
    add_multiline(slide, Inches(9), Inches(1.3), Inches(4), Inches(5.5), table_lines)
    add_notes(slide,
        "Az összefoglaló ábra a 6 algoritmus legjobb konfigurációját mutatja egymás mellett. "
        "A Silhouette és Davies-Bouldin indexek a bal tengelyen, a futásidő a jobb tengelyen. "
        "A BIRCH nyer mindkét fő metrikán, de a következő dián megmutatom, miért kell óvatosan "
        "értelmezni ezeket az eredményeket. A KMeans K=2 adja a legfairebb benchmarkot, mert "
        "minden egyes mintát beosztja klaszterbe."
    )

    # === SLIDE 9: Conclusions ===
    slide = prs.slides.add_slide(blank_layout)
    set_slide_bg(slide, BG_COLOR)
    add_text_box(slide, Inches(0.8), Inches(0.4), Inches(10), Inches(0.8),
                 "Módszertani tanulságok & Konklúzió", 32, ACCENT, True)
    add_multiline(slide, Inches(0.8), Inches(1.5), Inches(5.5), Inches(5.5), [
        ("A Silhouette-paradoxon", 22, HIGHLIGHT, True),
        ("", 6, TEXT_WHITE, False),
        ("• BIRCH thr=1.5: aggresszív CF-fa előszűrés", 16, TEXT_WHITE, False),
        ("  → alacsony K-nál 1 klasztert hoz létre", 15, TEXT_LIGHT, False),
        ("• HDBSCAN: 57% zaj eldobása", 16, TEXT_WHITE, False),
        ("  → csak a legsűrűbb magokat értékeli", 15, TEXT_LIGHT, False),
        ("• K-Means: 100% lefedettség, fair benchmark", 16, TEXT_WHITE, False),
        ("  → alacsonyabb Silhouette, de az összes", 15, TEXT_LIGHT, False),
        ("    38 161 mintát klaszterbe sorolja", 15, TEXT_LIGHT, False),
        ("", 8, TEXT_WHITE, False),
        ("Tanulság: a metrikák nem összehasonlíthatók", 17, RGBColor(0xFF, 0x66, 0x66), True),
        ("különböző lefedettségű algoritmusok között!", 17, RGBColor(0xFF, 0x66, 0x66), True),
    ])
    add_multiline(slide, Inches(7), Inches(1.5), Inches(5.8), Inches(5.5), [
        ("Ajánlás SOC / malware triage-hoz", 22, HIGHLIGHT, True),
        ("", 6, TEXT_WHITE, False),
        ("1. Első szűrés: K-Means K=3", 17, TEXT_WHITE, True),
        ("   Gyors, determinisztikus, 100% lefedett", 15, TEXT_LIGHT, False),
        ("   Interpretálható klaszter-profilok", 15, TEXT_LIGHT, False),
        ("", 6, TEXT_WHITE, False),
        ("2. Anomália-jelölés: HDBSCAN", 17, TEXT_WHITE, True),
        ("   A zaj-minták → prioritásos elemzésre", 15, TEXT_LIGHT, False),
        ("", 6, TEXT_WHITE, False),
        ("3. Finomhangolás: BIRCH n=4–6", 17, TEXT_WHITE, True),
        ("   Prefilterezett halmazon gyors szeparáció", 15, TEXT_LIGHT, False),
        ("", 10, TEXT_WHITE, False),
        ("Köszönjük a figyelmet!", 28, ACCENT, True),
    ])
    add_notes(slide,
        "A legfontosabb tanulság: a nyers Silhouette Score nem összehasonlítható különböző "
        "lefedettségű algoritmusok között. A BIRCH és HDBSCAN kiugró értékei módszertani "
        "artefaktumok — az egyik aggresszívan előszűr, a másik a minták felét zajnak minősíti. "
        "A K-Means K=3 a legfairebb benchmark, és a gyakorlatban a leghasználhatóbb: gyors, "
        "determinisztikus, 100% lefedettséget ad, és a 3 klaszter-profil könnyen interpretálható. "
        "Éles SOC környezetben a javaslatunk: K-Means az előszűrésre, HDBSCAN az anomália-jelölésre, "
        "és BIRCH a finomhangolásra a prefilterezett halmazon. Köszönjük a figyelmet!"
    )

    prs.save(PPTX_PATH)
    print(f"Presentation saved: {PPTX_PATH}")
    print(f"  {len(prs.slides)} slides with speaker notes")


if __name__ == "__main__":
    build_presentation()
