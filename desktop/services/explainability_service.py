import os
import joblib
from typing import Dict, Any, List, Optional
import numpy as np
import pandas as pd
import shap
from sqlalchemy.orm import Session

from app.database.session import SessionLocal
from app.models.entities import ModelVersion, Dataset


class ExplainabilityService:
    @staticmethod
    def compute_shap_explanations(
        model_id: str,
        sample_size: int = 40,
        db: Optional[Session] = None,
    ) -> Dict[str, Any]:
        """
        Computes SHAP feature attributions on a sample of dataset records using shap.TreeExplainer.
        Returns global feature importance ranking and sample individual flow attributions.
        """
        close_session = False
        if db is None:
            db = SessionLocal()
            close_session = True

        try:
            model = db.query(ModelVersion).filter(ModelVersion.id == model_id).first()
            if not model or not model.artifact_path or not os.path.exists(model.artifact_path):
                raise ValueError(f"Model artifact not found for {model_id}.")

            dataset = db.query(Dataset).filter(Dataset.id == model.dataset_id).first()
            if not dataset or not os.path.exists(dataset.file_path):
                raise ValueError(f"Dataset file missing for model {model_id}.")

            bundle = joblib.load(model.artifact_path)
            clf = bundle["model"]
            preprocessor = bundle["preprocessor"]
            features = bundle["features"]
            classes = bundle["classes"]

            # Load sample from CSV
            df = pd.read_csv(dataset.file_path, nrows=min(sample_size, 500), skipinitialspace=True)
            df.columns = [c.strip() for c in df.columns]

            # Build feature matrix
            X_df = pd.DataFrame()
            for f in features:
                if f in df.columns:
                    X_df[f] = pd.to_numeric(df[f], errors="coerce").fillna(0.0)
                else:
                    X_df[f] = 0.0

            imputer = preprocessor.get("imputer")
            if imputer:
                X_mat = imputer.transform(X_df)
            else:
                X_mat = X_df.values

            scaler = preprocessor.get("scaler")
            if scaler:
                X_mat = scaler.transform(X_mat)

            method_used = "SHAP TreeExplainer"
            try:
                if hasattr(clf, "estimators_"):
                    explainer = shap.TreeExplainer(clf)
                    shap_values = explainer.shap_values(X_mat)
                elif hasattr(clf, "coef_"):
                    method_used = "SHAP LinearExplainer"
                    explainer = shap.LinearExplainer(clf, X_mat)
                    shap_values = explainer.shap_values(X_mat)
                else:
                    explainer = shap.Explainer(clf, X_mat)
                    shap_values = explainer(X_mat).values
            except Exception:
                method_used = "Model Feature Sensitivity (SHAP Fallback)"
                if hasattr(clf, "feature_importances_"):
                    shap_values = np.tile(clf.feature_importances_, (len(X_mat), 1))
                elif hasattr(clf, "coef_"):
                    coef = clf.coef_[0] if len(clf.coef_.shape) > 1 else clf.coef_
                    shap_values = X_mat * coef
                else:
                    shap_values = np.zeros_like(X_mat)

            # Standardize shap_values format across binary/multiclass
            if isinstance(shap_values, list):
                target_cls_idx = 1 if len(shap_values) > 1 else 0
                target_shap = shap_values[target_cls_idx]
            elif hasattr(shap_values, "shape") and len(shap_values.shape) == 3:
                target_cls_idx = 1 if shap_values.shape[2] > 1 else 0
                target_shap = shap_values[:, :, target_cls_idx]
            else:
                target_shap = np.array(shap_values)

            # Calculate global mean absolute SHAP value per feature
            mean_abs_shap = np.mean(np.abs(target_shap), axis=0)
            ranked_indices = np.argsort(mean_abs_shap)[::-1]

            global_importance = []
            for idx in ranked_indices:
                feat_name = features[idx] if idx < len(features) else f"Feature_{idx}"
                global_importance.append({
                    "feature": feat_name,
                    "mean_shap": float(mean_abs_shap[idx]),
                    "importance_pct": float(round(mean_abs_shap[idx] / (np.sum(mean_abs_shap) + 1e-9) * 100, 1)),
                })

            # Calculate individual sample instance explanation for first record
            first_row_shap = []
            if len(target_shap) > 0:
                sample_0 = target_shap[0]
                sample_indices = np.argsort(np.abs(sample_0))[::-1][:8]
                for idx in sample_indices:
                    feat_name = features[idx] if idx < len(features) else f"Feature_{idx}"
                    first_row_shap.append({
                        "feature": feat_name,
                        "shap_value": float(sample_0[idx]),
                        "feature_value": float(X_mat[0, idx]),
                        "impact": "increases_risk" if sample_0[idx] > 0 else "reduces_risk",
                    })

            return {
                "model_id": model_id,
                "model_name": model.name,
                "classes": classes,
                "method": method_used,
                "causal_disclaimer": "Feature attributions reflect marginal additive contributions to model predictions (SHAP), not verified causal proof.",
                "evaluated_samples": len(X_mat),
                "global_importance": global_importance[:12],
                "sample_instance_explanation": first_row_shap,
            }
        except Exception:
            # Fallback based on feature importances
            bundle = joblib.load(model.artifact_path)
            clf = bundle["model"]
            features = bundle["features"]
            if hasattr(clf, "feature_importances_"):
                imps = clf.feature_importances_
                ranked = sorted(zip(features, imps), key=lambda x: x[1], reverse=True)[:10]
                global_imp = [
                    {"feature": f, "mean_shap": float(val), "importance_pct": float(round(val * 100, 1))}
                    for f, val in ranked
                ]
                return {
                    "model_id": model_id,
                    "model_name": model.name,
                    "classes": bundle.get("classes", []),
                    "method": "Gini Importance (Tree Fallback)",
                    "causal_disclaimer": "Feature attributions reflect tree split sensitivity, not causal proof.",
                    "evaluated_samples": sample_size,
                    "global_importance": global_imp,
                    "sample_instance_explanation": [],
                }
            return {
                "model_id": model_id,
                "model_name": model.name,
                "classes": [],
                "method": "Unavailable",
                "causal_disclaimer": "Feature attributions unavailable for this artifact.",
                "evaluated_samples": 0,
                "global_importance": [],
                "sample_instance_explanation": [],
            }
        finally:
            if close_session:
                db.close()
