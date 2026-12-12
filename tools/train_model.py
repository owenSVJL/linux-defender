#!/usr/bin/env python3
"""
ThreatNet-Lite trainer.

The shipped model is trained on a *synthetic* corpus that encodes the feature
distribution of common benign files and broad malware families. It is a real
(very small) neural network, but it is not a substitute for a signature
database. You can retrain it with your own labeled feature vectors.

Usage:
    python3 tools/train_model.py
    python3 tools/train_model.py --samples 20000 --epochs 400
"""
import argparse
import json
import math
import os
import random

import numpy as np

FEATURES = [
    "log_size", "entropy", "printable_ratio", "null_ratio", "high_byte_ratio",
    "is_elf", "elf_static", "elf_stripped", "elf_wx", "elf_suspicious_imports",
    "elf_max_section_entropy", "is_pe", "pe_suspicious_imports",
    "pe_max_section_entropy", "is_script", "has_shebang", "script_exec",
    "script_network", "script_obfuscation", "script_persistence",
    "download_execute", "base64_blob", "url_count", "ip_count",
    "double_extension", "risky_extension", "is_archive", "embedded_elf",
    "hidden_name", "executable_perm", "world_writable", "known_system_path",
    "upx", "crypto_wallet", "ransomware_strings", "keylogger_strings",
    "reverse_shell_strings", "many_sections", "overlay", "recent_modified",
]
assert len(FEATURES) == 40


def clip(v):
    return float(min(1.0, max(0.0, v)))


def noise(rng, v, amount=0.06):
    return clip(v + rng.gauss(0, amount))


def benign(rng):
    f = np.zeros(40, dtype=np.float32)
    kind = rng.choice(["text", "doc", "media", "system", "script", "archive", "config"])
    f[0] = rng.uniform(0.2, 0.95)
    f[1] = rng.uniform(0.15, 0.55)
    f[2] = rng.uniform(0.75, 1.0)
    f[3] = rng.uniform(0.0, 0.1)
    f[4] = rng.uniform(0.0, 0.1)
    f[31] = rng.uniform(0.5, 1.0) if kind in ("system", "media") else rng.uniform(0, 0.3)
    f[39] = rng.choice([0.0, 1.0])
    if kind == "script":
        f[14] = 1
        f[15] = 1
        f[25] = 0.4
        f[16] = rng.uniform(0, 0.4)
        f[17] = rng.uniform(0, 0.25)
        f[18] = rng.uniform(0, 0.2)
        f[22] = rng.uniform(0, 0.2)
        f[29] = rng.uniform(0, 1)
    if kind == "archive":
        f[26] = 1
        f[1] = rng.uniform(0.6, 0.9)
        f[2] = rng.uniform(0.2, 0.7)
    if kind == "doc":
        f[1] = rng.uniform(0.4, 0.75)
        f[2] = rng.uniform(0.4, 0.9)
        f[25] = 0.2
    for i in range(40):
        if i not in (0, 1, 2, 3, 4, 31, 39):
            f[i] = noise(rng, f[i], 0.01)
    return f, 0


def malware(rng):
    family = rng.choice(
        ["packed_elf", "dropper", "ransomware", "reverse_shell", "keylogger",
         "miner", "worm", "pe_malware", "macro", "rootkit", "wiper"]
    )
    f = np.zeros(40, dtype=np.float32)
    f[0] = rng.uniform(0.2, 0.9)
    f[1] = rng.uniform(0.55, 0.9)
    f[2] = rng.uniform(0.1, 0.6)
    f[3] = rng.uniform(0.0, 0.25)
    f[4] = rng.uniform(0.1, 0.5)
    f[39] = rng.choice([0.0, 1.0])
    f[28] = rng.choice([0.0, 0.0, 1.0])
    f[29] = rng.uniform(0.5, 1.0)
    f[30] = rng.uniform(0, 0.3)
    f[25] = rng.uniform(0.4, 1.0)
    f[1] = max(f[1], rng.uniform(0.55, 0.98))

    if family in ("packed_elf", "rootkit", "wiper", "miner", "worm", "keylogger"):
        f[5] = 1
        f[6] = rng.choice([0.0, 1.0])
        f[7] = rng.uniform(0.5, 1.0)
        f[8] = rng.uniform(0.2, 1.0)
        f[9] = rng.uniform(0.3, 1.0)
        f[10] = rng.uniform(0.7, 1.0)
        f[29] = 1
        f[37] = rng.uniform(0.2, 1.0)
        f[32] = rng.choice([0, 0, 0, 1])
        if family == "rootkit":
            f[9] = rng.uniform(0.6, 1.0)
            f[28] = 1
        if family == "miner":
            f[17] = 1
            f[22] = rng.uniform(0.5, 1.0)
            f[23] = rng.uniform(0.3, 1.0)
        if family == "keylogger":
            f[35] = rng.uniform(0.5, 1.0)
        if family == "worm":
            f[17] = 1
            f[23] = rng.uniform(0.4, 1.0)
            f[22] = rng.uniform(0.4, 1.0)
        if family == "wiper":
            f[1] = rng.uniform(0.85, 0.99)
            f[32] = rng.choice([0, 1])
    elif family in ("dropper", "ransomware", "reverse_shell", "macro"):
        if family == "macro":
            f[1] = rng.uniform(0.5, 0.8)
            f[26] = 1
            f[24] = rng.uniform(0.5, 1.0)
            f[20] = rng.uniform(0.4, 1.0)
            f[18] = rng.uniform(0.3, 1.0)
        else:
            f[14] = 1
            f[15] = rng.uniform(0.3, 1.0)
            f[16] = rng.uniform(0.4, 1.0)
            f[17] = rng.uniform(0.6, 1.0)
            f[18] = rng.uniform(0.3, 1.0)
            f[19] = rng.uniform(0.0, 0.8)
            f[20] = rng.uniform(0.4, 1.0)
            f[21] = rng.uniform(0.2, 1.0)
            f[22] = rng.uniform(0.2, 1.0)
            f[23] = rng.uniform(0.0, 1.0)
            f[29] = rng.uniform(0.5, 1.0)
            if family == "ransomware":
                f[33] = rng.uniform(0.4, 1.0)
                f[34] = rng.uniform(0.6, 1.0)
                f[1] = rng.uniform(0.7, 0.98)
            if family == "reverse_shell":
                f[36] = rng.uniform(0.7, 1.0)
                f[9] = rng.uniform(0.3, 1.0)
    else:  # pe_malware
        f[11] = 1
        f[12] = rng.uniform(0.4, 1.0)
        f[13] = rng.uniform(0.5, 1.0)
        f[10] = rng.uniform(0.5, 1.0)
        f[38] = rng.uniform(0.3, 1.0)
        f[26] = rng.choice([0, 0, 1])
        f[24] = rng.uniform(0.3, 1.0)
        f[16] = rng.uniform(0.2, 1.0)
        f[17] = rng.uniform(0.2, 1.0)
    for i in range(40):
        f[i] = noise(rng, f[i], 0.035)
    return f, 1


def make_dataset(n, seed=7):
    rng = random.Random(seed)
    xs, ys = [], []
    for _ in range(n):
        if rng.random() < 0.5:
            x, y = benign(rng)
        else:
            x, y = malware(rng)
        xs.append(x)
        ys.append(y)
    # Hard negatives: legitimate installer / dev scripts with one or two flags.
    for _ in range(n // 12):
        x, _ = benign(rng)
        x[14] = 1
        x[15] = 1
        x[16] = rng.uniform(0.3, 1.0)
        x[17] = rng.uniform(0.2, 0.8)
        x[20] = rng.uniform(0.2, 0.6)
        x[22] = rng.uniform(0.1, 0.5)
        x[29] = rng.uniform(0.5, 1.0)
        x[31] = 0.0
        xs.append(x)
        ys.append(0)
    return np.array(xs, dtype=np.float32), np.array(ys, dtype=np.float32).reshape(-1, 1)


def init_layer(rng, n_in, n_out):
    # He initialisation
    scale = math.sqrt(2.0 / n_in)
    return (rng.standard_normal((n_in, n_out)) * scale).astype(np.float32), np.zeros(n_out, dtype=np.float32)


def forward(model, x):
    acts = [x]
    for i, (w, b) in enumerate(model):
        z = acts[-1] @ w + b
        a = np.maximum(z, 0) if i < len(model) - 1 else 1 / (1 + np.exp(-z))
        acts.append(a)
    return acts


def train(x, y, hidden=(24, 12), epochs=260, lr=0.015, seed=42):
    rng = np.random.default_rng(seed)
    sizes = [x.shape[1], *hidden, 1]
    model = [init_layer(rng, sizes[i], sizes[i + 1]) for i in range(len(sizes) - 1)]
    m = [(np.zeros_like(w), np.zeros_like(b)) for w, b in model]
    v = [(np.zeros_like(w), np.zeros_like(b)) for w, b in model]
    beta1, beta2, eps = 0.9, 0.999, 1e-8
    n = x.shape[0]
    idx = np.arange(n)
    for epoch in range(1, epochs + 1):
        rng.shuffle(idx)
        total = 0.0
        for start in range(0, n, 128):
            batch = idx[start:start + 128]
            xb, yb = x[batch], y[batch]
            acts = forward(model, xb)
            out = acts[-1]
            out = np.clip(out, 1e-6, 1 - 1e-6)
            loss = -np.mean(yb * np.log(out) + (1 - yb) * np.log(1 - out))
            total += loss
            delta = (out - yb) / len(batch)
            grads = [None] * len(model)
            for i in range(len(model) - 1, -1, -1):
                w, _ = model[i]
                gw = acts[i].T @ delta
                gb = delta.sum(axis=0)
                grads[i] = (gw, gb)
                if i > 0:
                    delta = (delta @ w.T) * (acts[i] > 0)
            for i, (gw, gb) in enumerate(grads):
                mw, mb = m[i]
                vw, vb = v[i]
                mw = beta1 * mw + (1 - beta1) * gw
                mb = beta1 * mb + (1 - beta1) * gb
                vw = beta2 * vw + (1 - beta2) * (gw * gw)
                vb = beta2 * vb + (1 - beta2) * (gb * gb)
                m[i], v[i] = (mw, mb), (vw, vb)
                mw_hat = mw / (1 - beta1 ** epoch)
                mb_hat = mb / (1 - beta1 ** epoch)
                vw_hat = vw / (1 - beta2 ** epoch)
                vb_hat = vb / (1 - beta2 ** epoch)
                model[i][0][...] -= lr * mw_hat / (np.sqrt(vw_hat) + eps)
                model[i][1][...] -= lr * mb_hat / (np.sqrt(vb_hat) + eps)
        if epoch % 40 == 0:
            print(f"epoch {epoch:3d}  loss {total / (n / 128):.4f}")
    return model


def evaluate(model, x, y):
    p = forward(model, x)[-1].ravel()
    pred = p >= 0.5
    tp = np.sum(pred & (y.ravel() == 1))
    tn = np.sum(~pred & (y.ravel() == 0))
    fp = np.sum(pred & (y.ravel() == 0))
    fn = np.sum(~pred & (y.ravel() == 1))
    print(f"accuracy {(tp + tn) / len(y):.3f}  TPR {tp / (tp + fn):.3f}  "
          f"FPR {fp / (fp + tn):.3f}  ({int(tp)}/{int(fn)}/{int(fp)}/{int(tn)})")
    return p


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--samples", type=int, default=9000)
    ap.add_argument("--epochs", type=int, default=260)
    ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "..", "assets", "threatnet.json"))
    args = ap.parse_args()
    x, y = make_dataset(args.samples)
    order = np.random.default_rng(3).permutation(len(x))
    split = int(len(x) * 0.85)
    train_idx, test_idx = order[:split], order[split:]
    model = train(x[train_idx], y[train_idx], epochs=args.epochs)
    evaluate(model, x[test_idx], y[test_idx])
    payload = {
        "name": "ThreatNet-Lite",
        "version": "1.0.0",
        "description": "Réseau de neurones local à 1 300 paramètres pour le tri des fichiers. "
                       "Entraîné sur un corpus synthétique de caractéristiques statiques.",
        "inputs": 40,
        "features": FEATURES,
        "layers": [],
    }
    for i, (w, b) in enumerate(model):
        payload["layers"].append({
            "activation": "relu" if i < len(model) - 1 else "sigmoid",
            "weights": np.round(w.T, 5).tolist(),  # [out][in]
            "biases": np.round(b, 5).tolist(),
        })
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, separators=(",", ":"))
    size = os.path.getsize(args.out)
    params = sum(w.size + b.size for w, b in model)
    print(f"wrote {args.out} ({size / 1024:.1f} KiB, {params} parameters)")


if __name__ == "__main__":
    main()
