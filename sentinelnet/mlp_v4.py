"""Inference for UNSW-NB15 PyTorch MLP v4 (39 no_ttl features + Post-hoc Logit Adjustment)."""

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import torch
from torch import nn

from .connection import Connection
from .zeek_features import connections_to_unsw_frame

ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS_DIR = ROOT / "artifacts" / "mlp_v4"
DEFAULT_CHECKPOINT = ARTIFACTS_DIR / "best_unsw_nb15_mlp_v4_no_ttl.pt"
DEFAULT_PREPROCESSOR = ARTIFACTS_DIR / "preprocessor_v4_no_ttl.joblib"


class TabularMLP(nn.Module):
    def __init__(self, in_dim: int, num_classes: int, hidden_dims: Sequence[int] = (256, 128, 64), dropout: float = 0.25):
        super().__init__()
        layers: list[nn.Module] = []
        prev = in_dim
        for width in hidden_dims:
            layers.extend((
                nn.Linear(prev, width),
                nn.BatchNorm1d(width),
                nn.ReLU(inplace=True),
                nn.Dropout(dropout),
            ))
            prev = width
        layers.append(nn.Linear(prev, num_classes))
        self.net = nn.Sequential(*layers)

    def forward(self, values: torch.Tensor) -> torch.Tensor:
        return self.net(values)


@dataclass(frozen=True, slots=True)
class MlpV4Prediction:
    predicted_class: str
    confidence: float
    probabilities: dict[str, float]
    ml_alert: bool


class MlpV4Detector:
    """UNSW-NB15 MLP v4 detector using 39 no_ttl features and Post-hoc Logit Adjustment."""

    def __init__(
        self,
        checkpoint_path: Path = DEFAULT_CHECKPOINT,
        preprocessor_path: Path = DEFAULT_PREPROCESSOR,
    ):
        self.checkpoint_path = Path(checkpoint_path)
        self.preprocessor_path = Path(preprocessor_path)
        self.preprocessor = joblib.load(self.preprocessor_path)
        checkpoint = torch.load(self.checkpoint_path, map_location="cpu", weights_only=True)

        weights = checkpoint["state_dict"]
        hidden_dims = [int(weights[f"net.{index}.weight"].shape[0]) for index in (0, 4, 8)]
        self.model = TabularMLP(int(checkpoint["in_dim"]), int(checkpoint["num_classes"]), hidden_dims)
        self.model.load_state_dict(weights)
        self.model.eval()

        self.classes = tuple(str(name) for name in checkpoint["class_names"])
        self.experiment = str(checkpoint.get("experiment", "v4_no_ttl · CE + LogitAdj (39 cols)"))
        self.tau = float(checkpoint.get("tau", 0.0))
        raw_priors = checkpoint.get("log_priors")
        self.log_priors = (
            np.asarray(raw_priors, dtype=np.float32)
            if raw_priors is not None
            else np.zeros(len(self.classes), dtype=np.float32)
        )
        self.features = tuple(str(name) for name in self.preprocessor.feature_names_in_)

        if len(self.preprocessor.get_feature_names_out()) != int(checkpoint["in_dim"]):
            raise ValueError("Preprocessor and MLP v4 checkpoint feature dimensions do not match.")

    def predict_frame(self, frame: pd.DataFrame) -> list[MlpV4Prediction]:
        if frame.empty:
            return []
        ordered = frame.loc[:, list(self.features)]
        matrix = self.preprocessor.transform(ordered).astype(np.float32)
        with torch.inference_mode():
            logits = self.model(torch.from_numpy(matrix))
            if self.tau != 0.0:
                adjustment = torch.from_numpy(self.log_priors) * self.tau
                logits = logits - adjustment
            probs = logits.softmax(dim=1).numpy()

        results: list[MlpV4Prediction] = []
        for row_probs in probs:
            best_idx = int(row_probs.argmax())
            predicted = self.classes[best_idx]
            results.append(
                MlpV4Prediction(
                    predicted_class=predicted,
                    confidence=float(row_probs[best_idx]),
                    probabilities={
                        name: float(value)
                        for name, value in zip(self.classes, row_probs, strict=True)
                    },
                    ml_alert=predicted != "Normal",
                )
            )
        return results

    def predict_connections(self, connections: Sequence[Connection]) -> list[MlpV4Prediction]:
        if not connections:
            return []
        frame = connections_to_unsw_frame(connections)
        return self.predict_frame(frame)
