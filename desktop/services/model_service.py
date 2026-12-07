import os
import json
import joblib
from typing import Dict, Any, List, Optional, Tuple
import pandas as pd
import numpy as np
from sqlalchemy.orm import Session, joinedload
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
    roc_auc_score,
)

from app.core.config import settings
from app.database.session import SessionLocal
from app.models.entities import ModelVersion, ModelEvaluation, Dataset
from app.datasets.processor import is_headerless_unsw_file, UNSW_NB15_CANONICAL_COLUMNS


class ModelService:
    @staticmethod
    def list_models(db: Optional[Session] = None) -> List[ModelVersion]:
        close_session = False
        if db is None:
            db = SessionLocal()
            close_session = True
        try:
            return db.query(ModelVersion).options(
                joinedload(ModelVersion.evaluations),
                joinedload(ModelVersion.dataset)
            ).order_by(ModelVersion.created_at.desc()).all()
        finally:
            if close_session:
                db.close()

    @staticmethod
    def get_model(model_id: str, db: Optional[Session] = None) -> Optional[ModelVersion]:
        close_session = False
        if db is None:
            db = SessionLocal()
            close_session = True
        try:
            return db.query(ModelVersion).options(
                joinedload(ModelVersion.evaluations),
                joinedload(ModelVersion.dataset)
            ).filter(ModelVersion.id == model_id).first()
        finally:
            if close_session:
                db.close()

    @staticmethod
    def train_model(
        dataset_id: str,
        name: str = "Random Forest IDS Baseline",
        algorithm: str = "random_forest",
        n_estimators: int = 100,
        max_depth: Optional[int] = 12,
        c_param: float = 1.0,
        max_iter: int = 1000,
        test_size: float = 0.2,
        random_state: int = 42,
        db: Optional[Session] = None,
    ) -> Tuple[ModelVersion, ModelEvaluation]:
        """
        Trains a leak-free supervised intrusion detection classifier.
        Evaluates metrics on the held-out test split, persists the artifact, and stores records in SQLite.
        """
        close_session = False
        if db is None:
            db = SessionLocal()
            close_session = True

        try:
            dataset = db.query(Dataset).filter(Dataset.id == dataset_id).first()
            if not dataset:
                raise ValueError(f"Dataset {dataset_id} not found.")

            if not os.path.exists(dataset.file_path):
                raise FileNotFoundError(f"File missing for dataset: {dataset.file_path}")

            target_col = dataset.target_column
            valid_target_candidates = ["Label", "label", "attack_cat", "attack_category", "class", "Class", "target"]

            # Load dataset into pandas (checking for headerless UNSW-NB15 files)
            if is_headerless_unsw_file(dataset.file_path):
                df = pd.read_csv(dataset.file_path, names=UNSW_NB15_CANONICAL_COLUMNS, header=None, skipinitialspace=True, low_memory=False)
                if not target_col or target_col not in df.columns or target_col in ("0.7", "2", ""):
                    target_col = "attack_cat" if "attack_cat" in df.columns else "label"
                    dataset.target_column = target_col
                    dataset.columns_json = json.dumps(UNSW_NB15_CANONICAL_COLUMNS)
                    db.commit()
            else:
                df = pd.read_csv(dataset.file_path, skipinitialspace=True)
                df.columns = [c.strip() for c in df.columns]
                
                # Prioritize valid discrete intrusion label candidates over misconfigured continuous/feature columns
                detected_cand = next((cand for cand in valid_target_candidates if cand in df.columns), None)
                if detected_cand and (
                    not target_col
                    or target_col not in df.columns
                    or target_col not in valid_target_candidates
                    or (pd.api.types.is_numeric_dtype(df[target_col]) and df[target_col].nunique() > 20)
                ):
                    target_col = detected_cand
                    dataset.target_column = target_col
                    db.commit()
                elif not target_col or target_col not in df.columns:
                    for cand in valid_target_candidates:
                        if cand in df.columns:
                            target_col = cand
                            dataset.target_column = target_col
                            db.commit()
                            break

            if not target_col or target_col not in df.columns:
                raise ValueError(f"Dataset {dataset.name} has no valid target column (checked '{target_col}').")

            # For very large datasets (> 100,000 rows), stratified subsample up to 50,000 rows
            # to guarantee fast background training and preserve UI responsiveness
            total_rows_original = len(df)
            if len(df) > 50000:
                y_temp = (
                    df[target_col]
                    .fillna("BENIGN")
                    .astype(str)
                    .str.strip()
                    .replace({"nan": "BENIGN", "NaN": "BENIGN", "None": "BENIGN", "": "BENIGN"})
                )
                strat_sample = y_temp if y_temp.nunique() > 1 and int(y_temp.value_counts().min()) >= 2 else None
                try:
                    df, _ = train_test_split(df, train_size=50000, random_state=random_state, stratify=strat_sample)
                except Exception:
                    df = df.sample(n=50000, random_state=random_state)

            # Drop constant or identifier-like text columns with extreme cardinality
            y_raw = (
                df[target_col]
                .fillna("BENIGN")
                .astype(str)
                .str.strip()
                .replace({"nan": "BENIGN", "NaN": "BENIGN", "None": "BENIGN", "": "BENIGN"})
            )
            X_raw = df.drop(columns=[target_col])

            # Filter feature columns: keep numeric and manageable categoricals
            feature_cols: List[str] = []
            categorical_cols: List[str] = []
            for col in X_raw.columns:
                # Drop IP address / timestamp strings that cause artificial leakage
                col_lower = col.lower()
                if "ip" in col_lower or "timestamp" in col_lower or "time" in col_lower or "id" == col_lower:
                    continue

                if pd.api.types.is_numeric_dtype(X_raw[col]):
                    feature_cols.append(col)
                elif X_raw[col].nunique() < 50:
                    categorical_cols.append(col)
                    feature_cols.append(col)

            if not feature_cols:
                # Fallback to all columns except target
                feature_cols = [c for c in X_raw.columns if c != target_col]

            X = X_raw[feature_cols].copy()

            # Target encoding
            label_encoder = LabelEncoder()
            y_encoded = label_encoder.fit_transform(y_raw)
            classes = [str(cls) for cls in label_encoder.classes_]

            # 1. Stratified train/test split FIRST to prevent data leakage
            stratify = y_encoded if len(np.unique(y_encoded)) > 1 and np.min(np.bincount(y_encoded)) >= 2 else None
            X_train_df, X_test_df, y_train, y_test = train_test_split(
                X, y_encoded, test_size=test_size, random_state=random_state, stratify=stratify
            )

            # Check duplicate records between train and test splits (duplicate leakage detection)
            train_record_hashes = set(hash(tuple(row)) for row in X_train_df.values)
            test_duplicate_count = sum(1 for row in X_test_df.values if hash(tuple(row)) in train_record_hashes)

            # 2. Fit categorical encoders ONLY on training split
            cat_encoders = {}
            for c in categorical_cols:
                enc = LabelEncoder()
                X_train_df[c] = enc.fit_transform(X_train_df[c].fillna("unknown").astype(str).str.strip())
                # Map unseen test labels to a fallback value
                test_vals = X_test_df[c].fillna("unknown").astype(str).str.strip()
                known_classes = set(enc.classes_)
                fallback_class = enc.classes_[0] if len(enc.classes_) > 0 else "unknown"
                test_vals_clean = test_vals.apply(lambda v: v if v in known_classes else fallback_class)
                X_test_df[c] = enc.transform(test_vals_clean)
                cat_encoders[c] = enc

            # 3. Replace infinities with NaNs and fit SimpleImputer ONLY on X_train
            X_train_clean = X_train_df.replace([np.inf, -np.inf], np.nan)
            X_test_clean = X_test_df.replace([np.inf, -np.inf], np.nan)

            imputer = SimpleImputer(strategy="median")
            X_train = imputer.fit_transform(X_train_clean)
            X_test = imputer.transform(X_test_clean)

            # 4. Model instantiations & feature scaling
            if algorithm == "neural_mlp":
                from sklearn.neural_network import MLPClassifier
                scaler = StandardScaler()
                X_train = scaler.fit_transform(X_train)
                X_test = scaler.transform(X_test)
                clf = MLPClassifier(
                    hidden_layer_sizes=(128, 64, 32),
                    activation="relu",
                    max_iter=max(120, max_iter),
                    early_stopping=True,
                    random_state=random_state,
                )
                hyperparams = {"hidden_layers": [128, 64, 32], "max_iter": max(120, max_iter), "test_size": test_size}
                preprocessor = {
                    "imputer": imputer,
                    "scaler": scaler,
                    "cat_encoders": cat_encoders,
                    "features": feature_cols,
                    "label_encoder": label_encoder
                }
            elif algorithm == "logistic_regression":
                scaler = StandardScaler()
                X_train = scaler.fit_transform(X_train)
                X_test = scaler.transform(X_test)
                clf = LogisticRegression(C=c_param, max_iter=max_iter, random_state=random_state)
                hyperparams = {"C": c_param, "max_iter": max_iter, "test_size": test_size}
                preprocessor = {
                    "imputer": imputer,
                    "scaler": scaler,
                    "cat_encoders": cat_encoders,
                    "features": feature_cols,
                    "label_encoder": label_encoder
                }
            else:
                clf = RandomForestClassifier(
                    n_estimators=n_estimators,
                    max_depth=max_depth,
                    random_state=random_state,
                    n_jobs=-1
                )
                hyperparams = {"n_estimators": n_estimators, "max_depth": max_depth, "test_size": test_size}
                preprocessor = {
                    "imputer": imputer,
                    "cat_encoders": cat_encoders,
                    "features": feature_cols,
                    "label_encoder": label_encoder
                }

            clf.fit(X_train, y_train)

            # Evaluate strictly on held-out test set
            y_pred = clf.predict(X_test)

            acc = float(accuracy_score(y_test, y_pred))
            prec = float(precision_score(y_test, y_pred, average="macro", zero_division=0))
            rec = float(recall_score(y_test, y_pred, average="macro", zero_division=0))
            f1 = float(f1_score(y_test, y_pred, average="macro", zero_division=0))

            # Compute ROC-AUC on held-out test predictions if probabilities available
            roc_auc_val = None
            if hasattr(clf, "predict_proba"):
                try:
                    y_prob = clf.predict_proba(X_test)
                    if len(classes) == 2 and y_prob.shape[1] == 2:
                        roc_auc_val = float(roc_auc_score(y_test, y_prob[:, 1]))
                    elif len(classes) > 2:
                        roc_auc_val = float(roc_auc_score(y_test, y_prob, multi_class="ovr", average="macro"))
                except Exception:
                    roc_auc_val = None

            # Confusion matrix
            all_labels = list(range(len(classes)))
            cm = confusion_matrix(y_test, y_pred, labels=all_labels).tolist()
            report_dict = classification_report(y_test, y_pred, labels=all_labels, target_names=classes, output_dict=True, zero_division=0)
            
            # Add metadata to report_dict for UI transparency and audit integrity
            report_dict["_metadata"] = {
                "model_name": name,
                "dataset_id": dataset.id,
                "dataset_name": dataset.name,
                "algorithm": algorithm,
                "hyperparams": hyperparams,
                "test_samples_count": len(y_test),
                "train_samples_count": len(y_train),
                "total_dataset_rows": total_rows_original,
                "duplicate_leakage_count": test_duplicate_count,
                "roc_auc": roc_auc_val,
                "is_synthetic": bool(dataset.is_synthetic),
                "dataset_type": dataset.dataset_type or "unknown",
                "sha256_hash": dataset.sha256_hash,
                "dataset_provenance": json.loads(dataset.provenance_json or "{}"),
                "is_small_sample": len(y_test) < 30,
                "small_sample_warning": f"Small dataset size ({total_rows_original} rows). Held-out test split evaluated on {len(y_test)} samples." if len(y_test) < 30 else None,
            }

            # False positive rate approximation
            fpr = 0.0
            if len(classes) == 2:
                # Binary: cm is [[TN, FP], [FN, TP]]
                if len(cm) == 2 and len(cm[0]) == 2:
                    tn, fp = cm[0][0], cm[0][1]
                    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
            else:
                # Multi-class average FPR
                cm_arr = np.array(cm)
                fps = cm_arr.sum(axis=0) - np.diag(cm_arr)
                tns = cm_arr.sum() - (cm_arr.sum(axis=1) + cm_arr.sum(axis=0) - np.diag(cm_arr))
                denom = fps + tns
                fpr_list = np.divide(fps, denom, out=np.zeros_like(fps, dtype=float), where=denom != 0)
                fpr = float(np.mean(fpr_list))

            # Create ModelVersion entity
            model_ver = ModelVersion(
                name=name,
                algorithm=algorithm,
                dataset_id=dataset.id,
                feature_columns_json=json.dumps(feature_cols),
                target_column=target_col,
                target_classes_json=json.dumps(classes),
                hyperparams_json=json.dumps(hyperparams),
                status="ready",
            )
            db.add(model_ver)
            db.commit()
            db.refresh(model_ver)

            # Save artifact to disk
            artifact_filename = f"model_{model_ver.id}.joblib"
            artifact_path = os.path.join(settings.MODEL_DIR, artifact_filename)
            joblib.dump({"model": clf, "preprocessor": preprocessor, "classes": classes, "features": feature_cols}, artifact_path)

            model_ver.artifact_path = artifact_path

            # Create ModelEvaluation entity
            evaluation = ModelEvaluation(
                model_id=model_ver.id,
                test_samples_count=len(y_test),
                accuracy=acc,
                precision_macro=prec,
                recall_macro=rec,
                f1_macro=f1,
                false_positive_rate=fpr,
                confusion_matrix_json=json.dumps(cm),
                classification_report_json=json.dumps(report_dict),
            )
            db.add(evaluation)
            db.commit()
            db.refresh(evaluation)

            return model_ver, evaluation
        finally:
            if close_session:
                db.close()

    @staticmethod
    def get_feature_importances(model_id: str, db: Optional[Session] = None) -> List[Dict[str, Any]]:
        """
        Extracts feature importances from a trained tree model.
        """
        model = ModelService.get_model(model_id, db=db)
        if not model or not model.artifact_path or not os.path.exists(model.artifact_path):
            return []

        data = joblib.load(model.artifact_path)
        clf = data.get("model")
        features = data.get("features", [])

        if hasattr(clf, "feature_importances_"):
            importances = clf.feature_importances_
            pairs = sorted(zip(features, importances), key=lambda x: x[1], reverse=True)
            return [{"feature": feat, "importance": float(imp)} for feat, imp in pairs]
        elif hasattr(clf, "coef_"):
            coef = clf.coef_
            if coef.ndim > 1:
                coef_mag = np.mean(np.abs(coef), axis=0)
            else:
                coef_mag = np.abs(coef)
            norm = float(np.sum(coef_mag)) if np.sum(coef_mag) > 0 else 1.0
            norm_mag = coef_mag / norm
            pairs = sorted(zip(features, norm_mag), key=lambda x: x[1], reverse=True)
            return [{"feature": feat, "importance": float(imp)} for feat, imp in pairs]

        return []

    @staticmethod
    def predict_record(model_id: str, record_dict: Dict[str, Any], db: Optional[Session] = None) -> Dict[str, Any]:
        """
        Scores a single flow record against a saved model.
        """
        model = ModelService.get_model(model_id, db=db)
        if not model or not model.artifact_path or not os.path.exists(model.artifact_path):
            raise FileNotFoundError(f"Model artifact not found for {model_id}.")

        bundle = joblib.load(model.artifact_path)
        clf = bundle["model"]
        preprocessor = bundle["preprocessor"]
        features = bundle["features"]
        classes = bundle["classes"]

        # Build feature vector
        row_vals = []
        for feat in features:
            val = record_dict.get(feat, 0.0)
            try:
                row_vals.append(float(val))
            except Exception:
                row_vals.append(0.0)

        X_in = np.array([row_vals])
        imputer = preprocessor.get("imputer")
        if imputer:
            X_in = imputer.transform(X_in)

        scaler = preprocessor.get("scaler")
        if scaler:
            X_in = scaler.transform(X_in)

        pred_idx = clf.predict(X_in)[0]
        pred_label = classes[pred_idx] if pred_idx < len(classes) else str(pred_idx)

        probabilities = {}
        if hasattr(clf, "predict_proba"):
            probs = clf.predict_proba(X_in)[0]
            for idx, prob in enumerate(probs):
                cls_name = classes[idx] if idx < len(classes) else str(idx)
                probabilities[cls_name] = float(prob)

        confidence = probabilities.get(pred_label, 1.0)

        return {
            "prediction": pred_label,
            "confidence": confidence,
            "probabilities": probabilities,
            "features_used": len(features),
        }
