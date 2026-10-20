import os
import sys

# Ensure backend and project root are in sys.path
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
backend_dir = os.path.join(project_root, "backend")

if project_root not in sys.path:
    sys.path.insert(0, project_root)
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)

from PySide6.QtWidgets import QApplication
from PySide6.QtCore import Qt
from app.database.session import init_db, SessionLocal
from desktop.services.agent_service import AgentService
from desktop.services.dataset_service import DatasetService
from desktop.main_window import MainWindow


def main():
    # 1. Initialize SQLite Database & Models
    init_db()

    # 2. Seed default demo data if empty
    db = SessionLocal()
    try:
        AgentService.list_investigations(db=db)
        datasets = DatasetService.list_datasets(db=db)
        if not datasets:
            try:
                DatasetService.load_sample_dataset("cicids2017", db=db)
            except Exception:
                pass
    finally:
        db.close()

    # Check for headless test mode (e.g., automated test run without active display)
    if "--check" in sys.argv or "--test" in sys.argv:
        print("EVIDENCEOS Native Desktop: Initialization & Sanity Check Succeeded.")
        app = QApplication.instance() or QApplication(sys.argv)
        window = MainWindow()
        print(f"MainWindow instantiated successfully. Views in stack: {window.stack.count()}, Navigation items: {window.nav_list.count()}")
        sys.exit(0)

    # 3. Launch PySide6 GUI Event Loop
    app = QApplication(sys.argv)
    app.setApplicationName("EVIDENCEOS")
    app.setOrganizationName("EVIDENCEOS Forensics")

    window = MainWindow()
    window.show()

    sys.exit(app.exec())


if __name__ == "__main__":
    main()
