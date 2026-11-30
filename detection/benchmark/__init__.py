"""
detection/benchmark
===================
Six-Model Anomaly Detection Comparison Study and Benchmarking Suite.
"""
from detection.benchmark.models import (
    BaseBenchmarkModel,
    IsolationForestBenchmark,
    LOFBenchmark,
    OneClassSVMBenchmark,
    AutoencoderBenchmark,
    VAEBenchmark,
    DAEBenchmark,
    create_model_registry,
)

__all__ = [
    "BaseBenchmarkModel",
    "IsolationForestBenchmark",
    "LOFBenchmark",
    "OneClassSVMBenchmark",
    "AutoencoderBenchmark",
    "VAEBenchmark",
    "DAEBenchmark",
    "create_model_registry",
]
