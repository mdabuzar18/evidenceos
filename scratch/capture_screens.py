import os
import sys
import time
from PySide6.QtWidgets import QApplication
from PySide6.QtCore import Qt, QTimer

# Ensure project root is in sys.path
sys.path.insert(0, os.path.abspath("."))
sys.path.insert(0, os.path.abspath("backend"))

from desktop.main_window import MainWindow

def main():
    app = QApplication.instance() or QApplication(sys.argv)
    
    window = MainWindow()
    window.resize(1440, 900)
    window.show()
    app.processEvents()
    time.sleep(0.5)

    out_dir = os.path.abspath("artifacts/phase5_screenshots")
    os.makedirs(out_dir, exist_ok=True)
    brain_dir = "/Users/abuzar/.gemini/antigravity/brain/ee9655ce-9a64-4457-8131-27892a142d7c"

    # Screen indexes:
    # 0: Alerts (OverviewView)
    # 1: Datasets (DatasetsView)
    # 2: Model Training (ModelsView)
    # 3: Investigations (InvestigationView)
    # 4: Explainability (ExplainabilityView)
    # 5: Evidence Explorer (EvidenceExplorerView)
    # 6: Research Evaluation (EvaluationView)
    # 7: Domain Intelligence (DomainReputationView)
    # 8: Reports (ReportsView)
    # 9: Settings (SettingsView)

    screens = [
        (1, "01_datasets_view"),
        (2, "02_models_view_with_dataset_lineage"),
        (7, "03_domain_view_clean_state"),
        (8, "04_reports_view_provenance"),
        (3, "05_investigation_view_clarity"),
        (4, "06_explainability_view"),
    ]

    for tab_idx, name in screens:
        window.switch_tab(tab_idx)
        app.processEvents()
        time.sleep(0.3)
        pix = window.grab()
        file_path = os.path.join(out_dir, f"{name}.png")
        pix.save(file_path)
        brain_path = os.path.join(brain_dir, f"{name}.png")
        pix.save(brain_path)
        print(f"Captured: {file_path}")

    print("All screenshots captured successfully.")

if __name__ == "__main__":
    main()
