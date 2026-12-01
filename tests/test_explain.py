import numpy as np
import lightgbm as lgb
from scipy.sparse import csr_matrix

from src.explain import contributions, reasons_from_shap


def test_contributions_handles_sparse_input():
    """LightGBM returns sparse SHAP values for sparse input.

    Regression test: indexing a csr row with an int yields a 1xN sparse
    matrix, so ``float(...)`` used to fail in the dashboard's Score button.
    """
    rng = np.random.default_rng(0)
    X = rng.random((80, 4))
    y = (X[:, 0] + X[:, 1] > 1.0).astype(int)
    booster = lgb.train(
        {"objective": "binary", "verbosity": -1, "num_leaves": 3,
         "min_data_in_leaf": 5},
        lgb.Dataset(X, y),
        num_boost_round=10,
    )

    dense = contributions(booster, X[:3])
    sparse = contributions(booster, csr_matrix(X[:3]))

    assert dense.shape == (3, 4)
    assert np.allclose(dense, sparse, atol=1e-6)

    reasons = reasons_from_shap(sparse[0], ["a", "b", "c", "d"], k=3)
    assert len(reasons) == 3
    assert all(isinstance(r["shap"], float) for r in reasons)
    assert all(r["direction"] in ("raises risk", "lowers risk") for r in reasons)
