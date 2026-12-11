"""Feature-space FGSM / PGD against a neural network on Layer-1 features, plus PGD adversarial training.

Why a separate MLP: HistGradientBoosting is piecewise-constant (zero gradient almost everywhere).
This module evaluates the white-box gradient threat model (L-inf perturbations in standardized feature
space over continuous/count attacker-controllable URL features, projected onto valid domain bounds)
alongside the discrete black-box URL mutation engine in `phishield.mutate`.

Important caveat: feature-space perturbations are an upper bound on real evasion because features are
coupled (changing path length also changes URL length and character entropy; not every perturbed vector
maps back to a valid URL).

Usage: python -m phishield.adv_nn
"""
import json
import numpy as np

from .data import build
from .features import FEATURE_NAMES, vectorize

# Continuous / count lexical features an attacker can shift smoothly by editing subdomain/path/query padding.
# Binary indicators (is_https, susp_tld, has_ip, ...) are excluded from continuous L-inf steps because
# fractional values are unrealizable and cause gradient-masking shortcuts; discrete flips are covered by `mutate.py`.
MUTABLE = [
    "len_url", "len_host", "len_path", "n_dots", "n_subdomains", "n_hyphens_host",
    "n_digits_host", "digit_ratio_url", "n_params", "entropy_host", "entropy_path",
    "tr_trap_words", "tr_trap_in_host",
]
MUT_IDX = np.array([FEATURE_NAMES.index(n) for n in MUTABLE])


class MLP:
    def __init__(self, d, h1=64, h2=32, pos_weight=1.0, seed=0):
        r = np.random.default_rng(seed)
        self.W1 = r.normal(0, np.sqrt(2 / d), (d, h1))
        self.b1 = np.zeros(h1)
        self.W2 = r.normal(0, np.sqrt(2 / h1), (h1, h2))
        self.b2 = np.zeros(h2)
        self.W3 = r.normal(0, np.sqrt(2 / h2), (h2, 1))
        self.b3 = np.zeros(1)
        self.pw = pos_weight

    def _fwd(self, X):
        Z1 = X @ self.W1 + self.b1
        A1 = np.maximum(Z1, 0)
        Z2 = A1 @ self.W2 + self.b2
        A2 = np.maximum(Z2, 0)
        logits = (A2 @ self.W3 + self.b3).ravel()
        p = 1 / (1 + np.exp(-np.clip(logits, -30, 30)))
        return Z1, A1, Z2, A2, logits, p

    def logits(self, X):
        return self._fwd(X)[-2]

    def forward(self, X):
        return self._fwd(X)[-1]

    def grad_x(self, X, y):
        """Gradient of weighted binary cross-entropy w.r.t. input X."""
        Z1, A1, Z2, A2, _, p = self._fwd(X)
        w = np.where(y == 1, self.pw, 1.0)
        dlogits = (w * (p - y))[:, None]
        dA2 = dlogits @ self.W3.T
        dZ2 = dA2 * (Z2 > 0)
        dA1 = dZ2 @ self.W2.T
        dZ1 = dA1 * (Z1 > 0)
        return dZ1 @ self.W1.T

    def step(self, X, y, lr, state, wd=1e-4):
        n = len(y)
        Z1, A1, Z2, A2, _, p = self._fwd(X)
        w = np.where(y == 1, self.pw, 1.0)
        dlogits = (w * (p - y) / n)[:, None]
        g = {"W3": A2.T @ dlogits + wd * self.W3, "b3": dlogits.sum(0)}
        dZ2 = (dlogits @ self.W3.T) * (Z2 > 0)
        g["W2"] = A1.T @ dZ2 + wd * self.W2
        g["b2"] = dZ2.sum(0)
        dZ1 = (dZ2 @ self.W2.T) * (Z1 > 0)
        g["W1"] = X.T @ dZ1 + wd * self.W1
        g["b1"] = dZ1.sum(0)
        for k, v in g.items():
            m, s, t = state.setdefault(k, [np.zeros_like(v), np.zeros_like(v), 0])
            t += 1
            m = 0.9 * m + 0.1 * v
            s = 0.999 * s + 0.001 * (v * v)
            state[k] = [m, s, t]
            mh = m / (1 - 0.9 ** t)
            sh = s / (1 - 0.999 ** t)
            setattr(self, k, getattr(self, k) - lr * mh / (np.sqrt(sh) + 1e-8))


def pgd(model, X, y, eps, lo, hi, steps=10, alpha=None, mask=MUT_IDX, random_start=False, rng=None):
    """L-inf PGD on mutable features, projected onto both the eps-ball around X and valid domain bounds [lo, hi]."""
    if eps <= 0:
        return X.copy()
    alpha = alpha if alpha is not None else (eps if steps == 1 else 2.5 * eps / steps)
    Xa = X.copy()
    if random_start and steps > 1:
        r = rng or np.random.default_rng(0)
        Xa[:, mask] += r.uniform(-eps, eps, size=(len(X), len(mask)))
        Xa = np.clip(np.clip(Xa, X - eps, X + eps), lo, hi)
    for _ in range(steps):
        g = model.grad_x(Xa, y)
        Xa[:, mask] = Xa[:, mask] + alpha * np.sign(g[:, mask])
        Xa = np.clip(Xa, X - eps, X + eps)
        Xa = np.clip(Xa, lo, hi)
    return Xa


def train(Xtr, ytr, lo, hi, adv_eps=0.0, epochs=30, bs=256, seed=0):
    pw = float((ytr == 0).sum() / max((ytr == 1).sum(), 1))
    m = MLP(Xtr.shape[1], pos_weight=pw, seed=seed)
    r = np.random.default_rng(seed)
    state = {}
    for _ in range(epochs):
        idx = r.permutation(len(Xtr))
        for i in range(0, len(idx), bs):
            b = idx[i:i + bs]
            Xb, yb = Xtr[b], ytr[b]
            if adv_eps > 0:
                # Standard Madry min-max training: perturb ALL samples (both classes) so the network
                # cannot learn a "perturbed => phishing" shortcut (gradient masking).
                Xb = pgd(m, Xb, yb, adv_eps, lo, hi, steps=7, random_start=True, rng=r)
            m.step(Xb, yb, 2e-3, state)
    return m


def evaluate(m, Xte, yte, thr_logit, eps_list, lo, hi):
    ph = yte == 1
    Xp, yp = Xte[ph], yte[ph]
    out = {
        "clean_recall": round(float((m.logits(Xp) >= thr_logit).mean()), 4),
        "fpr": round(float((m.logits(Xte[~ph]) >= thr_logit).mean()), 5),
    }
    for eps in eps_list:
        xf = pgd(m, Xp, yp, eps, lo, hi, steps=1, alpha=eps)
        xp = pgd(m, Xp, yp, eps, lo, hi, steps=20, random_start=True)
        out[f"fgsm_eps{eps}_recall"] = round(float((m.logits(xf) >= thr_logit).mean()), 4)
        out[f"pgd20_eps{eps}_recall"] = round(float((m.logits(xp) >= thr_logit).mean()), 4)
    return out


def main():
    train_df, test_df, _, _ = build()
    Xtr_raw = vectorize(train_df.url)
    Xte_raw = vectorize(test_df.url)
    ytr = train_df.label.values.astype(float)
    yte = test_df.label.values.astype(float)

    # Log-compress heavy-tailed non-negative features, then standardize on fit split only
    k = int(len(Xtr_raw) * 0.85)
    Xtr_l = np.log1p(np.maximum(Xtr_raw, 0))
    Xte_l = np.log1p(np.maximum(Xte_raw, 0))
    mu = Xtr_l[:k].mean(0)
    sd = Xtr_l[:k].std(0) + 1e-6
    Xtr = (Xtr_l - mu) / sd
    Xte = (Xte_l - mu) / sd

    # Domain-valid box bounds in standardized space (non-negative raw counts; ratio <= 1)
    raw_min = np.zeros(len(FEATURE_NAMES))
    raw_max = np.max(Xtr_raw[:k], axis=0) * 1.5 + 1.0
    raw_max[FEATURE_NAMES.index("digit_ratio_url")] = 1.0
    lo = (np.log1p(raw_min) - mu) / sd
    hi = (np.log1p(raw_max) - mu) / sd

    # Shuffle train before fit/val split so validation contains both real PhishTank and TR-augmented rows
    perm = np.random.default_rng(0).permutation(len(Xtr))
    Xf, yf, Xv, yv = Xtr[perm[:k]], ytr[perm[:k]], Xtr[perm[k:]], ytr[perm[k:]]

    def thr_for(m, max_fpr=0.005):
        neg = np.sort(m.logits(Xv)[yv == 0])
        return float(neg[min(int(len(neg) * (1 - max_fpr)), len(neg) - 1)])

    eps_list = [0.25, 0.5, 1.0]
    plain = train(Xf, yf, lo, hi, adv_eps=0.0)
    tp = thr_for(plain)
    adv = train(Xf, yf, lo, hi, adv_eps=0.5)
    ta = thr_for(adv)

    res = {
        "mutable_features": MUTABLE,
        "perturbation_space": "L_inf in log1p-standardized continuous URL features, projected to valid bounds",
        "standard_mlp": {"logit_threshold": round(tp, 3), **evaluate(plain, Xte, yte, tp, eps_list, lo, hi)},
        "pgd_trained_mlp_eps0.5": {"logit_threshold": round(ta, 3), **evaluate(adv, Xte, yte, ta, eps_list, lo, hi)},
    }
    json.dump(res, open("reports/pgd_results.json", "w"), indent=2)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
