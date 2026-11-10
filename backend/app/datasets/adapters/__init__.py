"""EVIDENCEOS Dataset Adapters Package.

Registers all standard and domain-agnostic cybersecurity dataset adapters.
"""

from app.datasets.adapters.base import BaseDatasetAdapter
from app.datasets.adapters.registry import DatasetAdapterRegistry
from app.datasets.adapters.cicids2017 import CICIDS2017Adapter
from app.datasets.adapters.cse_cic_ids2018 import CSECICIDS2018Adapter
from app.datasets.adapters.unsw_nb15 import UNSWNB15Adapter
from app.datasets.adapters.ton_iot import ToNIoTAdapter
from app.datasets.adapters.bot_iot import BotIoTAdapter
from app.datasets.adapters.pcap_zeek import ZeekLogAdapter, PCAPBinaryAdapter
from app.datasets.adapters.generic import GenericTabularAdapter


def register_all_adapters() -> None:
    """Registers all built-in dataset adapters with DatasetAdapterRegistry."""
    DatasetAdapterRegistry.register(CICIDS2017Adapter)
    DatasetAdapterRegistry.register(CSECICIDS2018Adapter)
    DatasetAdapterRegistry.register(UNSWNB15Adapter)
    DatasetAdapterRegistry.register(ToNIoTAdapter)
    DatasetAdapterRegistry.register(BotIoTAdapter)
    DatasetAdapterRegistry.register(ZeekLogAdapter)
    DatasetAdapterRegistry.register(PCAPBinaryAdapter)
    DatasetAdapterRegistry.register(GenericTabularAdapter)


# Auto-register upon import
register_all_adapters()

__all__ = [
    "BaseDatasetAdapter",
    "DatasetAdapterRegistry",
    "CICIDS2017Adapter",
    "CSECICIDS2018Adapter",
    "UNSWNB15Adapter",
    "ToNIoTAdapter",
    "BotIoTAdapter",
    "ZeekLogAdapter",
    "PCAPBinaryAdapter",
    "GenericTabularAdapter",
    "register_all_adapters",
]
