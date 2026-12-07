import os
import joblib
from typing import Dict, Any, List, Optional
import numpy as np
import pandas as pd
import shap
from sqlalchemy.orm import Session

from app.database.session import SessionLocal
import json
from app.models.entities import ModelVersion, Dataset, Alert


class ExplainabilityService:
    @staticmethod
    def compute_shap_explanations(
        model_id: str,
        alert_id: Optional[str] = None,
        sample_size: int = 40,
        db: Optional[Session] = None,
    ) -> Dict[str, Any]:
        """
        Computes SHAP feature attributions on a sample of dataset records and/or a specific alert instance.
        Returns global feature importance ranking, genuine SHAP attribution for the selected alert,
        model identity, and explicit distinction between true SHAP and fallback explanations.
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
            classes = bundle.get("classes", [])

            # Load sample from CSV (handle headerless UNSW-NB15 or custom column metadata)
            df = pd.read_csv(dataset.file_path, nrows=min(sample_size, 500), skipinitialspace=True)
            df.columns = [str(c).strip() for c in df.columns]
            if not any(f in df.columns for f in features):
                try:
                    stored_cols = json.loads(dataset.columns_json or "[]")
                    if len(stored_cols) == df.shape[1]:
                        df = pd.read_csv(
                            dataset.file_path,
                            nrows=min(sample_size, 500),
                            header=None,
                            names=[str(c).strip() for c in stored_cols],
                            skipinitialspace=True,
                        )
                except Exception:
                    pass

            # Build feature matrix with explicit index so row count is always preserved
            cat_encoders = preprocessor.get("cat_encoders", {})
            X_df = pd.DataFrame(index=df.index)
            for f in features:
                if f in df.columns:
                    if f in cat_encoders:
                        enc = cat_encoders[f]
                        known = set(enc.classes_)
                        fb = enc.classes_[0] if len(enc.classes_) > 0 else "unknown"
                        vals = df[f].fillna("unknown").astype(str).str.strip().apply(lambda v: v if v in known else fb)
                        X_df[f] = enc.transform(vals)
                    else:
                        X_df[f] = pd.to_numeric(df[f], errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0.0)
                else:
                    X_df[f] = 0.0

            X_df = X_df.replace([np.inf, -np.inf], 0.0).fillna(0.0)

            imputer = preprocessor.get("imputer")
            if imputer:
                X_mat = imputer.transform(X_df)
            else:
                X_mat = X_df.values

            scaler = preprocessor.get("scaler")
            if scaler:
                X_mat = scaler.transform(X_mat)

            # If a specific alert is provided, extract its real features
            target_instance_mat = None
            alert_obj = None
            observed_raw_values: Dict[str, Any] = {}
            if alert_id:
                alert_obj = db.query(Alert).filter(Alert.id == alert_id).first()
                if alert_obj:
                    try:
                        observed_raw_values = json.loads(alert_obj.raw_features_json or "{}")
                    except Exception:
                        observed_raw_values = {}

                    inst_df = pd.DataFrame(index=[0])
                    for f in features:
                        v = observed_raw_values.get(f, observed_raw_values.get(f.strip(), 0.0))
                        num_v = pd.to_numeric(v, errors="coerce")
                        val = float(num_v) if pd.notnull(num_v) and np.isfinite(float(num_v)) else 0.0
                        inst_df[f] = [val]

                    if imputer:
                        inst_mat = imputer.transform(inst_df)
                    else:
                        inst_mat = inst_df.values
                    if scaler:
                        inst_mat = scaler.transform(inst_mat)
                    target_instance_mat = inst_mat

            is_genuine_shap = True
            method_used = "SHAP TreeExplainer"
            explainer = None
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
                is_genuine_shap = False
                method_used = "Model Feature Sensitivity (SHAP Fallback - Not True SHAP)"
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

            # Calculate individual instance explanation
            instance_shap_rows = []
            pred_class = None
            pred_conf = None
            inst_to_explain = target_instance_mat if target_instance_mat is not None else (X_mat[:1] if len(X_mat) > 0 else None)

            if inst_to_explain is not None:
                try:
                    pred_class = str(clf.predict(inst_to_explain)[0])
                    if hasattr(clf, "predict_proba"):
                        proba = clf.predict_proba(inst_to_explain)[0]
                        pred_conf = float(np.max(proba))
                except Exception:
                    pred_class = alert_obj.attack_category if alert_obj else "Unknown"

                # Instance-specific SHAP values
                inst_shap_vals = None
                if explainer and is_genuine_shap:
                    try:
                        raw_sv = explainer.shap_values(inst_to_explain)
                        if isinstance(raw_sv, list):
                            inst_shap_vals = raw_sv[1 if len(raw_sv) > 1 else 0][0]
                        elif hasattr(raw_sv, "shape") and len(raw_sv.shape) == 3:
                            inst_shap_vals = raw_sv[0, :, 1 if raw_sv.shape[2] > 1 else 0]
                        else:
                            inst_shap_vals = np.array(raw_sv)[0]
                    except Exception:
                        inst_shap_vals = target_shap[0] if len(target_shap) > 0 else np.zeros(len(features))
                else:
                    inst_shap_vals = target_shap[0] if len(target_shap) > 0 else np.zeros(len(features))

                sample_indices = np.argsort(np.abs(inst_shap_vals))[::-1][:10]
                for idx in sample_indices:
                    feat_name = features[idx] if idx < len(features) else f"Feature_{idx}"
                    raw_val = observed_raw_values.get(feat_name, inst_to_explain[0, idx])
                    sv = float(inst_shap_vals[idx])
                    instance_shap_rows.append({
                        "feature": feat_name,
                        "shap_value": sv,
                        "observed_value": raw_val,
                        "feature_value": float(inst_to_explain[0, idx]),
                        "impact": "increases_risk" if sv > 0 else "reduces_risk",
                    })

            alert_uid = f"EVT-{alert_obj.id[:8].upper()}" if alert_obj else "First Sample Flow"
            return {
                "model_id": model_id,
                "model_name": model.name,
                "algorithm": model.algorithm,
                "classes": classes,
                "method": method_used,
                "is_genuine_shap": is_genuine_shap,
                "alert_id": alert_id,
                "alert_uid": alert_uid,
                "prediction": pred_class,
                "confidence": pred_conf,
                "causal_disclaimer": "Feature attributions reflect marginal additive contributions to model predictions (Shapley additive explanations), NOT verified causal proof.",
                "evaluated_samples": len(X_mat),
                "global_importance": global_importance[:12],
                "sample_instance_explanation": instance_shap_rows,
            }
        except Exception as exc:
            raise ValueError(f"SHAP explanation calculation failed for model {model_id}: {str(exc)}") from exc
        finally:
            if close_session:
                db.close()

    @staticmethod
    def compute_counterfactual(
        model_id: str,
        alert_id: str,
        db: Optional[Session] = None,
    ) -> Dict[str, Any]:
        """
        Computes minimum actionable feature perturbations to transition an anomalous flow
        to the BENIGN decision boundary using CounterfactualExplainer.
        """
        close_session = False
        if db is None:
            db = SessionLocal()
            close_session = True

        try:
            from app.investigation.counterfactual import CounterfactualExplainer

            model = db.query(ModelVersion).filter(ModelVersion.id == model_id).first()
            if not model or not model.artifact_path or not os.path.exists(model.artifact_path):
                raise ValueError(f"Model artifact not found for {model_id}.")

            alert = db.query(Alert).filter(Alert.id == alert_id).first()
            if not alert:
                raise ValueError(f"Alert {alert_id} not found.")

            bundle = joblib.load(model.artifact_path)
            clf = bundle["model"]
            features = bundle["features"]

            raw_feats = json.loads(alert.raw_features_json or "{}") if alert.raw_features_json else {}
            vec = [float(raw_feats.get(f, 0.0) or 0.0) for f in features]

            cf_res = CounterfactualExplainer.generate_counterfactual(
                model=clf,
                feature_names=features,
                flow_vector=vec,
                target_class="BENIGN",
            )
            cf_res["model_name"] = model.name
            cf_res["alert_uid"] = f"EVT-{alert.id[:8].upper()}"
            return cf_res
        finally:
            if close_session:
                db.close()
