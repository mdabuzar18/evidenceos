import os
import sys
import time
from PySide6.QtWidgets import QApplication
from PySide6.QtCore import Qt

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

    brain_dir = "/Users/abuzar/.gemini/antigravity/brain/ee9655ce-9a64-4457-8131-27892a142d7c"
    out_dir = os.path.abspath("artifacts/phase5_screenshots")
    os.makedirs(out_dir, exist_ok=True)

    # Switch to Domain Intelligence (Tab 7)
    window.switch_tab(7)
    app.processEvents()
    time.sleep(0.5)

    domain_view = window.view_domains
    # If history has rows, select the first row
    if domain_view.table_history.rowCount() > 0:
        domain_view.table_history.selectRow(0)
        domain_view._on_history_row_selected()
        app.processEvents()
        time.sleep(0.5)

    pix = window.grab()
    out_file = os.path.join(out_dir, "domain_intelligence_accuracy_updated.png")
    brain_file = os.path.join(brain_dir, "domain_intelligence_accuracy_updated.png")
    pix.save(out_file)
    pix.save(brain_file)
    print(f"Captured: {out_file} and {brain_file}")

if __name__ == "__main__":
    main()
