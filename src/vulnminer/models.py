"""Fase 4 SEMMA (Model): Algoritmos de clasificación supervisada multietiqueta (Regresión Logística L2, Linear SVM y Random Forest)."""

from __future__ import annotations

import gzip
import pickle
from pathlib import Path
from typing import Any

import numpy as np
from scipy import sparse
from scipy.optimize import minimize
from scipy.sparse.linalg import svds


def _sigmoid(z: np.ndarray) -> np.ndarray:
    z = np.clip(z, -35.0, 35.0)
    return 1.0 / (1.0 + np.exp(-z))


def _balanced_weights(y: np.ndarray) -> np.ndarray:
    n = len(y)
    n_pos = max(int((y == 1).sum()), 1)
    n_neg = max(int((y == 0).sum()), 1)
    w_pos = n / (2.0 * n_pos)
    w_neg = n / (2.0 * n_neg)
    return np.where(y == 1, w_pos, w_neg)


class BinaryLogisticRegression:
    """Regresión Logística con regularización L2 y pesos balanceados optimizada vía L-BFGS-B."""

    def __init__(self, C: float = 1.0, max_iter: int = 200) -> None:
        self.C = C
        self.max_iter = max_iter
        self.w_: np.ndarray | None = None
        self.b_: float = 0.0

    def fit(self, X: sparse.csr_matrix, y: np.ndarray) -> "BinaryLogisticRegression":
        y = np.asarray(y, dtype=np.float64)
        n_samples, n_features = X.shape
        weights = _balanced_weights(y)
        reg = 1.0 / max(self.C, 1e-6)

        def loss_and_grad(params: np.ndarray) -> tuple[float, np.ndarray]:
            w = params[:-1]
            b = params[-1]
            z = X.dot(w) + b
            p = _sigmoid(z)
            eps = 1e-12
            loss = -np.mean(weights * (y * np.log(p + eps) + (1.0 - y) * np.log(1.0 - p + eps)))
            loss += 0.5 * (reg / n_samples) * float(np.dot(w, w))

            diff = weights * (p - y) / n_samples
            grad_w = np.asarray(X.T.dot(diff)).ravel() + (reg / n_samples) * w
            grad_b = float(np.sum(diff))
            return float(loss), np.append(grad_w, grad_b)

        init = np.zeros(n_features + 1, dtype=np.float64)
        res = minimize(
            loss_and_grad,
            init,
            jac=True,
            method="L-BFGS-B",
            options={"maxiter": self.max_iter},
        )
        self.w_ = res.x[:-1]
        self.b_ = float(res.x[-1])
        return self

    def predict_proba(self, X: sparse.csr_matrix) -> np.ndarray:
        z = X.dot(self.w_) + self.b_
        return _sigmoid(np.asarray(z).ravel())


class BinaryLinearSVM:
    """Support Vector Machine lineal (L2 Squared-Hinge Loss) con calibración sigmoidea."""

    def __init__(self, C: float = 1.0, max_iter: int = 200) -> None:
        self.C = C
        self.max_iter = max_iter
        self.w_: np.ndarray | None = None
        self.b_: float = 0.0
        self.platt_a_: float = 1.5
        self.platt_b_: float = 0.0

    def fit(self, X: sparse.csr_matrix, y: np.ndarray) -> "BinaryLinearSVM":
        y_bin = np.asarray(y, dtype=np.float64)
        y_signed = np.where(y_bin == 1, 1.0, -1.0)
        n_samples, n_features = X.shape
        weights = _balanced_weights(y_bin)
        reg = 1.0 / max(self.C, 1e-6)

        def loss_and_grad(params: np.ndarray) -> tuple[float, np.ndarray]:
            w = params[:-1]
            b = params[-1]
            scores = np.asarray(X.dot(w)).ravel() + b
            margins = 1.0 - y_signed * scores
            active = np.maximum(0.0, margins)

            loss = float(np.mean(weights * (active ** 2))) + 0.5 * (reg / n_samples) * float(np.dot(w, w))
            coeff = (-2.0 * weights * active * y_signed) / n_samples
            grad_w = np.asarray(X.T.dot(coeff)).ravel() + (reg / n_samples) * w
            grad_b = float(np.sum(coeff))
            return loss, np.append(grad_w, grad_b)

        init = np.zeros(n_features + 1, dtype=np.float64)
        res = minimize(
            loss_and_grad,
            init,
            jac=True,
            method="L-BFGS-B",
            options={"maxiter": self.max_iter},
        )
        self.w_ = res.x[:-1]
        self.b_ = float(res.x[-1])

        scores = np.asarray(X.dot(self.w_)).ravel() + self.b_

        def platt_loss(ab: np.ndarray) -> float:
            p = _sigmoid(ab[0] * scores + ab[1])
            eps = 1e-12
            return float(-np.mean(y_bin * np.log(p + eps) + (1.0 - y_bin) * np.log(1.0 - p + eps)))

        cal = minimize(platt_loss, np.array([1.5, 0.0]), method="Nelder-Mead", options={"maxiter": 150})
        self.platt_a_ = float(cal.x[0])
        self.platt_b_ = float(cal.x[1])
        return self

    def predict_proba(self, X: sparse.csr_matrix) -> np.ndarray:
        scores = np.asarray(X.dot(self.w_)).ravel() + self.b_
        return _sigmoid(self.platt_a_ * scores + self.platt_b_)


class _CARTNode:
    __slots__ = ("feature", "threshold", "left", "right", "prob")

    def __init__(
        self,
        prob: float,
        feature: int | None = None,
        threshold: float | None = None,
        left: "_CARTNode | None" = None,
        right: "_CARTNode | None" = None,
    ) -> None:
        self.prob = prob
        self.feature = feature
        self.threshold = threshold
        self.left = left
        self.right = right


class _DecisionTreeBinary:
    def __init__(self, max_depth: int = 8, min_samples_leaf: int = 3, max_features: int = 12, seed: int = 42) -> None:
        self.max_depth = max_depth
        self.min_samples_leaf = min_samples_leaf
        self.max_features = max_features
        self.seed = seed
        self.root_: _CARTNode | None = None

    def _build(self, X: np.ndarray, y: np.ndarray, w: np.ndarray, depth: int, rng: np.random.Generator) -> _CARTNode:
        w_sum = float(w.sum())
        pos_w = float(w[y == 1].sum())
        prob = pos_w / w_sum if w_sum > 0 else 0.0

        if depth >= self.max_depth or len(y) < 2 * self.min_samples_leaf or prob <= 1e-6 or prob >= 1.0 - 1e-6:
            return _CARTNode(prob=prob)

        n_features = X.shape[1]
        feat_indices = rng.choice(n_features, size=min(self.max_features, n_features), replace=False)

        best_gini = 1.0
        best_feat = None
        best_thr = None

        for feat in feat_indices:
            col = X[:, feat]
            uniq = np.unique(col)
            if len(uniq) <= 1:
                continue
            if len(uniq) > 8:
                thresholds = np.unique(np.quantile(col, [0.15, 0.3, 0.5, 0.7, 0.85]))
            else:
                thresholds = (uniq[:-1] + uniq[1:]) * 0.5

            for thr in thresholds:
                left_mask = col <= thr
                n_left = int(left_mask.sum())
                n_right = len(y) - n_left
                if n_left < self.min_samples_leaf or n_right < self.min_samples_leaf:
                    continue
                wl = float(w[left_mask].sum())
                wr = w_sum - wl
                if wl <= 0 or wr <= 0:
                    continue
                pl = float(w[left_mask & (y == 1)].sum()) / wl
                pr = (pos_w - pl * wl) / wr
                gl = 1.0 - pl * pl - (1.0 - pl) ** 2
                gr = 1.0 - pr * pr - (1.0 - pr) ** 2
                gini = (wl * gl + wr * gr) / w_sum
                if gini < best_gini:
                    best_gini = gini
                    best_feat = int(feat)
                    best_thr = float(thr)

        if best_feat is None:
            return _CARTNode(prob=prob)

        left_mask = X[:, best_feat] <= best_thr
        left_node = self._build(X[left_mask], y[left_mask], w[left_mask], depth + 1, rng)
        right_node = self._build(X[~left_mask], y[~left_mask], w[~left_mask], depth + 1, rng)
        return _CARTNode(prob=prob, feature=best_feat, threshold=best_thr, left=left_node, right=right_node)

    def fit(self, X: np.ndarray, y: np.ndarray, w: np.ndarray) -> "_DecisionTreeBinary":
        rng = np.random.default_rng(self.seed)
        self.root_ = self._build(X, y, w, 0, rng)
        return self

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        out = np.empty(X.shape[0], dtype=np.float64)
        for i in range(X.shape[0]):
            node = self.root_
            while node.feature is not None:
                if X[i, node.feature] <= node.threshold:
                    node = node.left
                else:
                    node = node.right
            out[i] = node.prob
        return out


class BinaryRandomForest:
    """Random Forest (ensamble CART con muestreo bootstrap y subespacio aleatorio) sobre características densas + SVD."""

    def __init__(
        self,
        n_estimators: int = 35,
        max_depth: int = 8,
        min_samples_leaf: int = 3,
        svd_components: int = 28,
        seed: int = 42,
    ) -> None:
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.min_samples_leaf = min_samples_leaf
        self.svd_components = svd_components
        self.seed = seed
        self.vt_: np.ndarray | None = None
        self.trees_: list[_DecisionTreeBinary] = []

    def _project(self, X: sparse.csr_matrix, fit: bool = False) -> np.ndarray:
        n_tail = 29
        n_tfidf = X.shape[1] - n_tail
        x_tfidf = X[:, :n_tfidf]
        x_tail = X[:, n_tfidf:].toarray()
        if fit:
            k = min(self.svd_components, max(2, min(x_tfidf.shape) - 2))
            _, _, vt = svds(x_tfidf, k=k, random_state=self.seed)
            self.vt_ = vt
        x_svd = x_tfidf.dot(self.vt_.T)
        return np.hstack([x_svd, x_tail])

    def fit(self, X: sparse.csr_matrix, y: np.ndarray) -> "BinaryRandomForest":
        y_arr = np.asarray(y, dtype=np.int32)
        X_dense = self._project(X, fit=True)
        w = _balanced_weights(y_arr)
        n = X_dense.shape[0]
        max_feat = max(4, int(np.sqrt(X_dense.shape[1])))
        rng = np.random.default_rng(self.seed)
        self.trees_ = []

        for i in range(self.n_estimators):
            idx = rng.integers(0, n, size=n)
            tree = _DecisionTreeBinary(
                max_depth=self.max_depth,
                min_samples_leaf=self.min_samples_leaf,
                max_features=max_feat,
                seed=self.seed + i * 17,
            )
            tree.fit(X_dense[idx], y_arr[idx], w[idx])
            self.trees_.append(tree)
        return self

    def predict_proba(self, X: sparse.csr_matrix) -> np.ndarray:
        X_dense = self._project(X, fit=False)
        return np.mean([t.predict_proba(X_dense) for t in self.trees_], axis=0)


class MultiLabelOWASPClassifier:
    """Clasificador supervisado One-vs-Rest para detección binaria y clasificación multietiqueta OWASP."""

    def __init__(
        self,
        name: str,
        estimator_cls: type,
        estimator_kwargs: dict[str, Any],
        label_names: list[str],
    ) -> None:
        self.name = name
        self.estimator_cls = estimator_cls
        self.estimator_kwargs = dict(estimator_kwargs)
        self.label_names = list(label_names)
        self.binary_estimator_ = None
        self.label_estimators_: dict[str, Any] = {}
        self.thresholds_: dict[str, float] = {lbl: 0.5 for lbl in self.label_names}
        self.binary_threshold_: float = 0.5

    def _new_estimator(self) -> Any:
        return self.estimator_cls(**self.estimator_kwargs)

    def fit(self, X: sparse.csr_matrix, y_binary: np.ndarray, Y_multi: np.ndarray) -> "MultiLabelOWASPClassifier":
        self.binary_estimator_ = self._new_estimator()
        self.binary_estimator_.fit(X, y_binary)

        self.label_estimators_ = {}
        for j, lbl in enumerate(self.label_names):
            est = self._new_estimator()
            est.fit(X, Y_multi[:, j])
            self.label_estimators_[lbl] = est
        return self

    def predict_proba(self, X: sparse.csr_matrix) -> tuple[np.ndarray, np.ndarray]:
        p_bin = self.binary_estimator_.predict_proba(X)
        p_multi = np.column_stack(
            [self.label_estimators_[lbl].predict_proba(X) for lbl in self.label_names]
        )
        return p_bin, p_multi

    def tune_thresholds(self, X_val: sparse.csr_matrix, y_val_bin: np.ndarray, Y_val_multi: np.ndarray) -> None:
        p_bin, p_multi = self.predict_proba(X_val)
        best_f1 = -1.0
        best_t = 0.5
        for t in np.linspace(0.35, 0.75, 17):
            pred = (p_bin >= t).astype(int)
            f1 = f1_binary(y_val_bin, pred)
            if f1 > best_f1:
                best_f1, best_t = f1, float(t)
        self.binary_threshold_ = best_t

        for j, lbl in enumerate(self.label_names):
            best_f1 = -1.0
            best_t = 0.5
            for t in np.linspace(0.35, 0.75, 17):
                pred = (p_multi[:, j] >= t).astype(int)
                f1 = f1_binary(Y_val_multi[:, j], pred)
                if f1 > best_f1:
                    best_f1, best_t = f1, float(t)
            self.thresholds_[lbl] = best_t

    def predict(self, X: sparse.csr_matrix) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
        p_bin, p_multi = self.predict_proba(X)
        y_bin_pred = (p_bin >= self.binary_threshold_).astype(int)
        Y_pred = np.zeros_like(p_multi, dtype=int)
        for j, lbl in enumerate(self.label_names):
            Y_pred[:, j] = (p_multi[:, j] >= self.thresholds_[lbl]).astype(int)
        return y_bin_pred, Y_pred, p_bin, p_multi


def f1_binary(y_true: np.ndarray, y_pred: np.ndarray) -> float:
    tp = int(((y_true == 1) & (y_pred == 1)).sum())
    fp = int(((y_true == 0) & (y_pred == 1)).sum())
    fn = int(((y_true == 1) & (y_pred == 0)).sum())
    denom = 2 * tp + fp + fn
    return (2.0 * tp / denom) if denom > 0 else 0.0


def classification_metrics_binary(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, float | int]:
    y_true = np.asarray(y_true, dtype=int)
    y_pred = np.asarray(y_pred, dtype=int)
    tp = int(((y_true == 1) & (y_pred == 1)).sum())
    fp = int(((y_true == 0) & (y_pred == 1)).sum())
    fn = int(((y_true == 1) & (y_pred == 0)).sum())
    tn = int(((y_true == 0) & (y_pred == 0)).sum())
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    acc = (tp + tn) / max(len(y_true), 1)
    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "accuracy": round(acc, 4),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "support": tp + fn,
    }


def save_model_bundle(path: Path, bundle: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "wb") as f:
        pickle.dump(bundle, f, protocol=pickle.HIGHEST_PROTOCOL)


def load_model_bundle(path: Path) -> dict:
    with gzip.open(path, "rb") as f:
        return pickle.load(f)
