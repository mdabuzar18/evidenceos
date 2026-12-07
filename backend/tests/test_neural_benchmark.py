"""Tests for DeepAutoencoderDetector, MultiModelBenchmarkEngine, Neural MLP training, and ROCCurveWidget."""

import numpy as np

from app.detection.neural_models import DeepAutoencoderDetector, MultiModelBenchmarkEngine
from app.models.entities import Dataset
from desktop.services.model_service import ModelService
from desktop.views.evaluation_view import EvaluationView
from desktop.widgets.chart_widgets import ROCCurveWidget


def test_deep_autoencoder_and_five_model_leaderboard():
    rng = np.random.default_rng(42)
    X_benign = rng.normal(0.0, 0.8, size=(60, 6))
    X_attack = rng.normal(4.5, 0.8, size=(40, 6))

    ae = DeepAutoencoderDetector(max_iter=60).fit(X_benign)
    scores_b = ae.score_samples(X_benign[:10])
    scores_a = ae.score_samples(X_attack[:10])
    assert float(np.mean(scores_a)) > float(np.mean(scores_b))

    X = np.vstack([X_benign, X_attack])
    y = np.array([0] * 60 + [1] * 40)
    res = MultiModelBenchmarkEngine.run_leaderboard(X[:70], X[70:], y[:70], y[70:])
    assert len(res["leaderboard"]) == 5
    assert len(res["roc_curves"]) == 5
    model_names = {r["model"] for r in res["leaderboard"]}
    assert "Neural MLP (128-64-32)" in model_names
    assert "Deep Autoencoder" in model_names
    assert "Zero-Day Ensemble" in model_names


def test_neural_mlp_model_service_training(db_session, tmp_path):
    csv_path = tmp_path / "nn_train.csv"
    lines = ["f1,f2,f3,label"]
    for i in range(25):
        lines.append(f"{i*0.1},{i*0.2},{i*0.05},BENIGN")
        lines.append(f"{10+i*0.1},{20+i*0.2},{30+i*0.05},DDoS")
    csv_path.write_text("\n".join(lines), encoding="utf-8")

    ds = Dataset(name="NN_Test", filename="nn_train.csv", file_path=str(csv_path), row_count=50, column_count=4, target_column="label")
    db_session.add(ds)
    db_session.flush()

    model_ver, eval_obj = ModelService.train_model(
        dataset_id=ds.id,
        algorithm="neural_mlp",
        name="Neural MLP Test",
        db=db_session,
    )
    assert model_ver.algorithm == "neural_mlp"
    assert eval_obj.accuracy >= 0.8


def test_evaluation_view_benchmark_tab_and_roc_widget(qapp):
    ev = EvaluationView()
    assert ev.tabs.count() == 4
    assert hasattr(ev, "table_leaderboard")
    assert hasattr(ev, "roc_widget")
    assert isinstance(ev.roc_widget, ROCCurveWidget)

    ev.roc_widget.set_curves([
        {"name": "Neural MLP", "auc": 0.991, "color": "#a855f7", "points": [(0.0, 0.0), (0.05, 0.95), (1.0, 1.0)]}
    ])
    ev.roc_widget.resize(480, 260)
    ev.roc_widget.show()
    qapp.processEvents()
    ev.deleteLater()
    qapp.processEvents()
