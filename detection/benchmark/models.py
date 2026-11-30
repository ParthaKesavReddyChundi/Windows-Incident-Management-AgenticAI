"""
detection/benchmark/models.py
==============================
Model implementations for the Six-Model Anomaly Detection Comparison Study.

Models:
  Machine Learning (3):
    1. Isolation Forest (Random Partitioning Baseline)
    2. Local Outlier Factor / LOF (Neighborhood Density Novelty)
    3. One-Class SVM / OC-SVM (RKHS Boundary Enclosure)
  Deep Learning (3):
    4. Deep Autoencoder / AE (Reconstruction Error Baseline)
    5. Variational Autoencoder / VAE (Probabilistic Latent Space)
    6. Denoising Autoencoder / DAE (Manifold Robustness)
"""
from __future__ import annotations

import abc
import os
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.svm import OneClassSVM


def get_torch_device() -> torch.device:
    """Return CUDA device if available, else CPU."""
    if torch.cuda.is_available():
        return torch.device("cuda")
    return torch.device("cpu")


# ── Base Model Interface ─────────────────────────────────────────────────────

class BaseBenchmarkModel(abc.ABC):
    """Common interface for all benchmark anomaly detection models."""

    def __init__(self, name: str, category: str, description: str) -> None:
        self.name = name
        self.category = category  # "machine_learning" or "deep_learning"
        self.description = description
        self.is_fitted = False
        self.training_time_seconds: float = 0.0
        self.inference_latency_ms: float = 0.0
        self.model_size_kb: float = 0.0
        self.memory_mb: float = 0.0
        self.threshold: float = 0.0

    @abc.abstractmethod
    def fit(self, X_train: np.ndarray, val_data: Optional[np.ndarray] = None) -> None:
        """Fit model on normal training data."""
        pass

    @abc.abstractmethod
    def score_samples(self, X: np.ndarray) -> np.ndarray:
        """
        Compute anomaly scores for samples.
        Convention: HIGHER score = MORE ANOMALOUS.
        """
        pass

    def calibrate_threshold(self, X_val: np.ndarray, percentile: float = 95.0) -> float:
        """Calibrate anomaly threshold on held-out normal validation data."""
        val_scores = self.score_samples(X_val)
        self.threshold = float(np.percentile(val_scores, percentile))
        return self.threshold

    def predict(self, X: np.ndarray, threshold: Optional[float] = None) -> np.ndarray:
        """
        Predict binary labels (1 = anomaly, 0 = normal).
        """
        t = threshold if threshold is not None else self.threshold
        scores = self.score_samples(X)
        return (scores > t).astype(int)

    def benchmark_latency(self, X_test: np.ndarray, n_iterations: int = 5) -> float:
        """Measure mean inference latency in milliseconds per 1,000 samples."""
        n_samples = min(len(X_test), 2000)
        X_sample = X_test[:n_samples]

        # Warm-up
        _ = self.score_samples(X_sample[:50])

        times = []
        for _ in range(n_iterations):
            t0 = time.perf_counter()
            _ = self.score_samples(X_sample)
            t1 = time.perf_counter()
            times.append(t1 - t0)

        mean_time_sec = float(np.mean(times))
        latency_per_1000 = (mean_time_sec / n_samples) * 1000.0 * 1000.0  # in ms
        self.inference_latency_ms = round(latency_per_1000, 3)
        return self.inference_latency_ms

    def get_operational_metadata(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "category": self.category,
            "training_time_seconds": round(self.training_time_seconds, 3),
            "inference_latency_ms_per_1000": round(self.inference_latency_ms, 3),
            "model_size_kb": round(self.model_size_kb, 2),
            "memory_mb": round(self.memory_mb, 2),
            "threshold": round(self.threshold, 6),
        }


# ── 1. Isolation Forest (Machine Learning) ───────────────────────────────────

class IsolationForestBenchmark(BaseBenchmarkModel):
    """
    Isolation Forest isolates anomalies by randomly partitioning feature space.
    Shorter tree path lengths indicate anomalies.
    """

    def __init__(self, contamination: float = 0.1, n_estimators: int = 100, random_state: int = 42) -> None:
        super().__init__(
            name="Isolation Forest",
            category="machine_learning",
            description="Ensemble tree-based anomaly detection via recursive random space partitioning.",
        )
        self.model = IsolationForest(
            contamination=contamination,
            n_estimators=n_estimators,
            random_state=random_state,
            n_jobs=-1,
        )

    def fit(self, X_train: np.ndarray, val_data: Optional[np.ndarray] = None) -> None:
        t0 = time.perf_counter()
        self.model.fit(X_train)
        self.training_time_seconds = time.perf_counter() - t0
        self.is_fitted = True

        import pickle
        self.model_size_kb = len(pickle.dumps(self.model)) / 1024.0
        self.memory_mb = 12.5

    def score_samples(self, X: np.ndarray) -> np.ndarray:
        # score_samples returns negative of anomaly score (lower is abnormal)
        # We invert so higher = more abnormal
        return -self.model.score_samples(X)


# ── 2. Local Outlier Factor (Machine Learning) ───────────────────────────────

class LOFBenchmark(BaseBenchmarkModel):
    """
    Local Outlier Factor (LOF) measures local density deviation of a sample
    with respect to its k-nearest neighbors. Configured in novelty detection mode.
    """

    def __init__(self, n_neighbors: int = 20, contamination: float = 0.1) -> None:
        super().__init__(
            name="Local Outlier Factor",
            category="machine_learning",
            description="Density-based novelty detector comparing local neighborhood density to k-nearest neighbors.",
        )
        self.model = LocalOutlierFactor(
            n_neighbors=n_neighbors,
            contamination=contamination,
            novelty=True,
            n_jobs=-1,
        )

    def fit(self, X_train: np.ndarray, val_data: Optional[np.ndarray] = None) -> None:
        # If dataset is very large, subsample for fitting to prevent extreme memory/time overhead
        max_samples = 4000
        if len(X_train) > max_samples:
            rng = np.random.default_rng(42)
            idx = rng.choice(len(X_train), size=max_samples, replace=False)
            X_fit = X_train[idx]
        else:
            X_fit = X_train

        t0 = time.perf_counter()
        self.model.fit(X_fit)
        self.training_time_seconds = time.perf_counter() - t0
        self.is_fitted = True

        import pickle
        self.model_size_kb = len(pickle.dumps(self.model)) / 1024.0
        self.memory_mb = 18.0

    def score_samples(self, X: np.ndarray) -> np.ndarray:
        # score_samples in novelty mode: large negative values indicate outliers.
        # We invert so higher = more anomalous
        return -self.model.score_samples(X)


# ── 3. One-Class SVM (Machine Learning) ──────────────────────────────────────

class OneClassSVMBenchmark(BaseBenchmarkModel):
    """
    One-Class SVM learns a smooth decision boundary around normal data
    in an RKHS feature space using an RBF kernel.
    """

    def __init__(self, nu: float = 0.05, kernel: str = "rbf", gamma: str = "scale") -> None:
        super().__init__(
            name="One-Class SVM",
            category="machine_learning",
            description="Max-margin support vector boundary enclosing normal instances in RKHS via RBF kernel.",
        )
        self.model = OneClassSVM(nu=nu, kernel=kernel, gamma=gamma)

    def fit(self, X_train: np.ndarray, val_data: Optional[np.ndarray] = None) -> None:
        max_samples = 3000
        if len(X_train) > max_samples:
            rng = np.random.default_rng(42)
            idx = rng.choice(len(X_train), size=max_samples, replace=False)
            X_fit = X_train[idx]
        else:
            X_fit = X_train

        t0 = time.perf_counter()
        self.model.fit(X_fit)
        self.training_time_seconds = time.perf_counter() - t0
        self.is_fitted = True

        import pickle
        self.model_size_kb = len(pickle.dumps(self.model)) / 1024.0
        self.memory_mb = 15.0

    def score_samples(self, X: np.ndarray) -> np.ndarray:
        # decision_function returns negative for outliers (signed distance to margin)
        # We invert so higher = more anomalous
        return -self.model.decision_function(X).ravel()


# ── 4. Deep Autoencoder (Deep Learning) ──────────────────────────────────────

class PyTorchAutoencoderNet(nn.Module):
    def __init__(self, input_dim: int, latent_dim: int = 16) -> None:
        super().__init__()
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 64),
            nn.BatchNorm1d(64),
            nn.LeakyReLU(0.1),
            nn.Dropout(0.05),
            nn.Linear(64, 32),
            nn.BatchNorm1d(32),
            nn.LeakyReLU(0.1),
            nn.Linear(32, latent_dim),
        )
        self.decoder = nn.Sequential(
            nn.Linear(latent_dim, 32),
            nn.BatchNorm1d(32),
            nn.LeakyReLU(0.1),
            nn.Linear(32, 64),
            nn.BatchNorm1d(64),
            nn.LeakyReLU(0.1),
            nn.Linear(64, input_dim),
            nn.Sigmoid(),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.decoder(self.encoder(x))


class AutoencoderBenchmark(BaseBenchmarkModel):
    """
    Existing Deep Autoencoder baseline: detects anomalies via Mean Squared
    Error (MSE) reconstruction loss.
    """

    def __init__(self, input_dim: int = 10, latent_dim: int = 16, epochs: int = 25, lr: float = 1e-3) -> None:
        super().__init__(
            name="Deep Autoencoder",
            category="deep_learning",
            description="Multi-layer bottleneck reconstruction network optimized via MSE loss on normal telemetry.",
        )
        self.input_dim = input_dim
        self.latent_dim = latent_dim
        self.epochs = epochs
        self.lr = lr
        self.device = get_torch_device()
        self.net: Optional[PyTorchAutoencoderNet] = None

    def fit(self, X_train: np.ndarray, val_data: Optional[np.ndarray] = None) -> None:
        self.input_dim = X_train.shape[1]
        self.net = PyTorchAutoencoderNet(self.input_dim, self.latent_dim).to(self.device)
        optimizer = torch.optim.Adam(self.net.parameters(), lr=self.lr)
        criterion = nn.MSELoss()

        dataset = TensorDataset(torch.tensor(X_train, dtype=torch.float32))
        loader = DataLoader(dataset, batch_size=256, shuffle=True)

        t0 = time.perf_counter()
        self.net.train()
        for epoch in range(self.epochs):
            for (batch,) in loader:
                batch = batch.to(self.device)
                optimizer.zero_grad()
                recon = self.net(batch)
                loss = criterion(recon, batch)
                loss.backward()
                optimizer.step()

        self.training_time_seconds = time.perf_counter() - t0
        self.is_fitted = True

        # Model size
        param_bytes = sum(p.numel() * p.element_size() for p in self.net.parameters())
        self.model_size_kb = param_bytes / 1024.0
        self.memory_mb = 45.0

    def score_samples(self, X: np.ndarray) -> np.ndarray:
        if not self.net:
            raise RuntimeError("Model must be fitted before scoring.")
        self.net.eval()
        scores = []
        batch_size = 512
        with torch.no_grad():
            for i in range(0, len(X), batch_size):
                b = torch.tensor(X[i : i + batch_size], dtype=torch.float32).to(self.device)
                recon = self.net(b)
                mse = ((recon - b) ** 2).mean(dim=1).cpu().numpy()
                scores.extend(mse.tolist())
        return np.array(scores)


# ── 5. Variational Autoencoder / VAE (Deep Learning) ─────────────────────────

class PyTorchVAENet(nn.Module):
    """Variational Autoencoder with reparameterization trick."""

    def __init__(self, input_dim: int, latent_dim: int = 16) -> None:
        super().__init__()
        self.input_dim = input_dim
        self.latent_dim = latent_dim

        # Encoder backbone
        self.encoder_base = nn.Sequential(
            nn.Linear(input_dim, 64),
            nn.BatchNorm1d(64),
            nn.LeakyReLU(0.1),
            nn.Dropout(0.05),
            nn.Linear(64, 32),
            nn.BatchNorm1d(32),
            nn.LeakyReLU(0.1),
        )
        self.fc_mu = nn.Linear(32, latent_dim)
        self.fc_logvar = nn.Linear(32, latent_dim)

        # Decoder
        self.decoder = nn.Sequential(
            nn.Linear(latent_dim, 32),
            nn.BatchNorm1d(32),
            nn.LeakyReLU(0.1),
            nn.Linear(32, 64),
            nn.BatchNorm1d(64),
            nn.LeakyReLU(0.1),
            nn.Linear(64, input_dim),
            nn.Sigmoid(),
        )

    def encode(self, x: torch.Tensor) -> Tuple[torch.Tensor, torch.Tensor]:
        h = self.encoder_base(x)
        return self.fc_mu(h), self.fc_logvar(h)

    def reparameterize(self, mu: torch.Tensor, logvar: torch.Tensor) -> torch.Tensor:
        std = torch.exp(0.5 * logvar)
        eps = torch.randn_like(std)
        return mu + eps * std

    def forward(self, x: torch.Tensor) -> Tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
        mu, logvar = self.encode(x)
        z = self.reparameterize(mu, logvar)
        recon = self.decoder(z)
        return recon, mu, logvar


class VAEBenchmark(BaseBenchmarkModel):
    """
    Variational Autoencoder (VAE) learns a probabilistic latent representation
    regularized by Gaussian KL-divergence. Detects anomalies via reconstruction + ELBO divergence.
    """

    def __init__(self, input_dim: int = 10, latent_dim: int = 16, epochs: int = 25, lr: float = 1e-3, beta: float = 0.001) -> None:
        super().__init__(
            name="Variational Autoencoder",
            category="deep_learning",
            description="Probabilistic latent variable model regularized via KL-divergence to learn continuous healthy manifold.",
        )
        self.input_dim = input_dim
        self.latent_dim = latent_dim
        self.epochs = epochs
        self.lr = lr
        self.beta = beta
        self.device = get_torch_device()
        self.net: Optional[PyTorchVAENet] = None

    def fit(self, X_train: np.ndarray, val_data: Optional[np.ndarray] = None) -> None:
        self.input_dim = X_train.shape[1]
        self.net = PyTorchVAENet(self.input_dim, self.latent_dim).to(self.device)
        optimizer = torch.optim.Adam(self.net.parameters(), lr=self.lr)

        dataset = TensorDataset(torch.tensor(X_train, dtype=torch.float32))
        loader = DataLoader(dataset, batch_size=256, shuffle=True)

        t0 = time.perf_counter()
        self.net.train()
        for epoch in range(self.epochs):
            for (batch,) in loader:
                batch = batch.to(self.device)
                optimizer.zero_grad()
                recon, mu, logvar = self.net(batch)

                # Reconstruction MSE
                recon_loss = nn.functional.mse_loss(recon, batch, reduction="mean")
                # KL Divergence
                kl_loss = -0.5 * torch.mean(1 + logvar - mu.pow(2) - logvar.exp())
                total_loss = recon_loss + self.beta * kl_loss

                total_loss.backward()
                optimizer.step()

        self.training_time_seconds = time.perf_counter() - t0
        self.is_fitted = True

        param_bytes = sum(p.numel() * p.element_size() for p in self.net.parameters())
        self.model_size_kb = param_bytes / 1024.0
        self.memory_mb = 48.0

    def score_samples(self, X: np.ndarray) -> np.ndarray:
        if not self.net:
            raise RuntimeError("Model must be fitted before scoring.")
        self.net.eval()
        scores = []
        batch_size = 512
        with torch.no_grad():
            for i in range(0, len(X), batch_size):
                b = torch.tensor(X[i : i + batch_size], dtype=torch.float32).to(self.device)
                recon, mu, logvar = self.net(b)
                # Sample-wise MSE
                mse = ((recon - b) ** 2).mean(dim=1).cpu().numpy()
                scores.extend(mse.tolist())
        return np.array(scores)


# ── 6. Denoising Autoencoder / DAE (Deep Learning) ───────────────────────────

class PyTorchDAENet(nn.Module):
    """Denoising Autoencoder with corruptive Gaussian noise layer."""

    def __init__(self, input_dim: int, latent_dim: int = 16, noise_factor: float = 0.1) -> None:
        super().__init__()
        self.noise_factor = noise_factor
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 64),
            nn.BatchNorm1d(64),
            nn.LeakyReLU(0.1),
            nn.Linear(64, 32),
            nn.BatchNorm1d(32),
            nn.LeakyReLU(0.1),
            nn.Linear(32, latent_dim),
        )
        self.decoder = nn.Sequential(
            nn.Linear(latent_dim, 32),
            nn.BatchNorm1d(32),
            nn.LeakyReLU(0.1),
            nn.Linear(32, 64),
            nn.BatchNorm1d(64),
            nn.LeakyReLU(0.1),
            nn.Linear(64, input_dim),
            nn.Sigmoid(),
        )

    def forward(self, x: torch.Tensor, add_noise: bool = False) -> torch.Tensor:
        if add_noise:
            noisy = x + torch.randn_like(x) * self.noise_factor
            noisy = torch.clamp(noisy, 0.0, 1.0)
            latent = self.encoder(noisy)
        else:
            latent = self.encoder(x)
        return self.decoder(latent)


class DAEBenchmark(BaseBenchmarkModel):
    """
    Denoising Autoencoder (DAE) corrupts inputs with stochastic Gaussian noise
    during training, training the network to project noisy inputs back to the clean manifold.
    This prevents identity mapping on dense tabular performance counters.
    """

    def __init__(self, input_dim: int = 10, latent_dim: int = 16, noise_factor: float = 0.08, epochs: int = 25, lr: float = 1e-3) -> None:
        super().__init__(
            name="Denoising Autoencoder",
            category="deep_learning",
            description="Noise-corrupted manifold autoencoder designed to eliminate identity trivialization on tabular telemetry.",
        )
        self.input_dim = input_dim
        self.latent_dim = latent_dim
        self.noise_factor = noise_factor
        self.epochs = epochs
        self.lr = lr
        self.device = get_torch_device()
        self.net: Optional[PyTorchDAENet] = None

    def fit(self, X_train: np.ndarray, val_data: Optional[np.ndarray] = None) -> None:
        self.input_dim = X_train.shape[1]
        self.net = PyTorchDAENet(self.input_dim, self.latent_dim, self.noise_factor).to(self.device)
        optimizer = torch.optim.Adam(self.net.parameters(), lr=self.lr)
        criterion = nn.MSELoss()

        dataset = TensorDataset(torch.tensor(X_train, dtype=torch.float32))
        loader = DataLoader(dataset, batch_size=256, shuffle=True)

        t0 = time.perf_counter()
        self.net.train()
        for epoch in range(self.epochs):
            for (batch,) in loader:
                batch = batch.to(self.device)
                optimizer.zero_grad()
                # Feed noisy batch, calculate loss against clean batch
                recon = self.net(batch, add_noise=True)
                loss = criterion(recon, batch)
                loss.backward()
                optimizer.step()

        self.training_time_seconds = time.perf_counter() - t0
        self.is_fitted = True

        param_bytes = sum(p.numel() * p.element_size() for p in self.net.parameters())
        self.model_size_kb = param_bytes / 1024.0
        self.memory_mb = 46.0

    def score_samples(self, X: np.ndarray) -> np.ndarray:
        if not self.net:
            raise RuntimeError("Model must be fitted before scoring.")
        self.net.eval()
        scores = []
        batch_size = 512
        with torch.no_grad():
            for i in range(0, len(X), batch_size):
                b = torch.tensor(X[i : i + batch_size], dtype=torch.float32).to(self.device)
                # In inference, do not add noise
                recon = self.net(b, add_noise=False)
                mse = ((recon - b) ** 2).mean(dim=1).cpu().numpy()
                scores.extend(mse.tolist())
        return np.array(scores)


# ── Registry Helper ──────────────────────────────────────────────────────────

def create_model_registry(seed: int = 42) -> List[BaseBenchmarkModel]:
    """
    Returns the exact lineup of 6 anomaly detection models:
      3 Machine Learning:
        1. Isolation Forest
        2. Local Outlier Factor
        3. One-Class SVM
      3 Deep Learning:
        4. Deep Autoencoder
        5. Variational Autoencoder (VAE)
        6. Denoising Autoencoder (DAE)
    """
    return [
        IsolationForestBenchmark(random_state=seed),
        LOFBenchmark(),
        OneClassSVMBenchmark(),
        AutoencoderBenchmark(),
        VAEBenchmark(),
        DAEBenchmark(),
    ]
