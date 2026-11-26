from __future__ import annotations
from typing import Dict
from .base import Provider, ProviderError
from .mock import MockProvider


def build_providers(config: dict, state) -> Dict[str, Provider]:
    out: Dict[str, Provider] = {}
    for p in config.get("providers", []):
        cloud, driver = p["cloud"], p.get("driver", "mock")
        if driver == "mock":
            out[cloud] = MockProvider(cloud, state)
        elif driver == "aws":
            from .aws import AwsProvider
            out[cloud] = AwsProvider(**{k: v for k, v in p.items() if k not in ("cloud", "driver")})
        else:
            raise ProviderError(f"unknown driver '{driver}' for cloud '{cloud}'")
    return out
