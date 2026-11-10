"""Universal Dataset Adapter Registry for EVIDENCEOS."""

from typing import Dict, Any, List, Tuple, Optional, Type
from app.datasets.adapters.base import BaseDatasetAdapter


class DatasetAdapterRegistry:
    """
    Singleton Registry managing dataset ingestion adapters.
    Avoids hardcoding dataset-specific logic throughout the workbench.
    """
    _adapters: Dict[str, Type[BaseDatasetAdapter]] = {}

    @classmethod
    def register(cls, adapter_class: Type[BaseDatasetAdapter]) -> None:
        """Registers a dataset adapter class."""
        cls._adapters[adapter_class.adapter_id] = adapter_class

    @classmethod
    def get(cls, adapter_id: str) -> Optional[Type[BaseDatasetAdapter]]:
        """Retrieves an adapter by unique ID."""
        return cls._adapters.get(adapter_id)

    @classmethod
    def list_adapters(cls) -> List[Dict[str, Any]]:
        """Lists all registered adapters and their metadata."""
        return [
            {
                "adapter_id": adapter.adapter_id,
                "adapter_version": adapter.adapter_version,
                "dataset_name": adapter.dataset_name,
                "telemetry_type": adapter.telemetry_type,
                "default_target_column": adapter.default_target_column,
                "canonical_column_count": len(adapter.canonical_columns),
            }
            for adapter in cls._adapters.values()
        ]

    @classmethod
    def match_adapter(
        cls,
        file_path: str,
        clean_columns: List[str],
    ) -> Tuple[str, str, float, str]:
        """
        Evaluates all registered adapters against an inspected file.
        Returns: (adapter_id, dataset_name, confidence_score, telemetry_type).
        Falls back to 'generic_tabular' if no specialized adapter claims high confidence.
        """
        best_id = "generic_tabular"
        best_name = "Generic Tabular Adapter"
        best_conf = 0.10
        best_telemetry = "network_flow"

        for adapter in cls._adapters.values():
            if adapter.adapter_id == "generic_tabular":
                continue
            try:
                handled, conf = adapter.can_handle(file_path, clean_columns)
                if handled and conf > best_conf:
                    best_conf = conf
                    best_id = adapter.adapter_id
                    best_name = adapter.dataset_name
                    best_telemetry = adapter.telemetry_type
            except Exception:
                continue

        # If no specialized adapter matched with >= 0.50 confidence, fall back to generic_tabular
        if best_conf < 0.50 and "generic_tabular" in cls._adapters:
            gen_adapter = cls._adapters["generic_tabular"]
            return "generic_tabular", gen_adapter.dataset_name, 0.40, gen_adapter.telemetry_type

        return best_id, best_name, round(best_conf, 2), best_telemetry
