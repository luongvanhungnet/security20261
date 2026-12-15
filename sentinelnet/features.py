"""The shared raw feature schema and scikit-learn preprocessor."""

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder

FEATURE_TYPES = {
    "proto": "string",
    "service": "string",
    "resp_p": "integer",
    "duration": "number",
    "orig_bytes": "integer",
    "resp_bytes": "integer",
    "orig_pkts": "integer",
    "resp_pkts": "integer",
    "conn_state": "string",
}
FEATURE_COLUMNS = tuple(FEATURE_TYPES)
CATEGORICAL_COLUMNS = [name for name, kind in FEATURE_TYPES.items() if kind == "string"]
NUMERIC_COLUMNS = [name for name in FEATURE_COLUMNS if name not in CATEGORICAL_COLUMNS]


def feature_frame(rows: pd.DataFrame) -> pd.DataFrame:
    """Select exactly the model inputs from normalized connection rows."""
    features = rows.loc[:, list(FEATURE_COLUMNS)].copy()
    for name in CATEGORICAL_COLUMNS:
        values = features[name].astype(object)
        features[name] = values.where(values.notna() & values.ne(""), np.nan)
    for name in NUMERIC_COLUMNS:
        features[name] = features[name].astype("float64")
    return features


def build_preprocessor() -> Pipeline:
    """Build an unfitted pipeline for raw training rows and normalized demo rows."""
    categorical = Pipeline([
        ("impute", SimpleImputer(
            strategy="constant", fill_value="(missing)", keep_empty_features=True,
        )),
        ("encode", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
    ])
    columns = ColumnTransformer([
        ("numeric", SimpleImputer(strategy="median", keep_empty_features=True), NUMERIC_COLUMNS),
        ("categorical", categorical, CATEGORICAL_COLUMNS),
    ])
    return Pipeline([
        ("features", FunctionTransformer(feature_frame)),
        ("columns", columns),
    ])
