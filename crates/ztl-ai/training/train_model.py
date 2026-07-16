#!/usr/bin/env python3
"""
ZTL-AI GBDT Training Pipeline
==============================
Offline tool — runs on your dev machine, NOT in the binary.
Output: src/ai/models/gbdt_v1.bin  (embedded into agent via include_bytes!)

Usage:
    python training/train_model.py

Requirements:
    pip install lightgbm numpy pandas scikit-learn

Training data sources:
  1. Synthetic samples generated from Sigma rules (generate_synthetic.py)
  2. Real engagement data (CSV format, added manually)
"""

import struct
import json
import numpy as np
import pandas as pd
from pathlib import Path

try:
    import lightgbm as lgb
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import roc_auc_score
except ImportError:
    print("ERROR: pip install lightgbm scikit-learn pandas numpy")
    raise

# ─── Feature columns (must match EnvironmentFeatures field order) ─────────────
FEATURE_COLS = [
    "os_type", "os_major", "os_build", "cpu_arch", "cpu_cores",
    "hvci_enabled", "sip_enabled", "selinux_mode", "apparmor_active",
    "amsi_enabled", "script_block_logging", "etw_active", "wdac_active",
    "admin_privileges", "powershell_version",
    "edr_vendor", "edr_version_major", "edr_has_kernel_driver",
    "edr_network_filter", "high_priority_edr_count", "total_security_procs",
    "edr_memory_scan", "sysmon_active",
    "ram_gb", "uptime_minutes", "debugger_present", "emulation_detected",
    "screen_width", "desktop_file_count", "recent_file_count",
    "sandbox_username", "disk_size_gb", "process_count", "mouse_active",
    "virtual_gpu", "hypervisor_bit", "browser_history_count", "font_count",
    "sandbox_registry_artifacts",
    "outbound_443", "outbound_80", "dns_working", "tls_inspection",
    "proxy_detected", "virtual_nic", "python_available", "bash_available",
    "res0", "res1", "res2", "res3", "res4",  # 5 reserved features
]
assert len(FEATURE_COLS) == 52, f"Expected 52 features, got {len(FEATURE_COLS)}"

# ─── Output heads ─────────────────────────────────────────────────────────────
# Each head is a binary classification: P(module X is detected in this env)
# Heads 0-16:  evasion modules  (EvasionModule enum, 17 modules)
# Heads 17-23: persistence methods (PersistenceMethod enum, 7 methods)
# Head 24:     sandbox probability
# Head 25:     C2 profile (0=teams, 1=win_update, 2=dns_https, 3=generic)

EVASION_MODULE_NAMES = [
    "interpreter_powershell", "interpreter_bash", "memory_only_exec",
    "hwbp_bypass", "sleep_obfuscation", "ghost_stack", "header_stomp",
    "indirect_syscall", "ppid_spoof", "dotnet_in_process", "bof_execution",
    "process_hollow", "timing_evasion", "signature_evasion",
    "behavior_camouflage", "token_theft", "pool_party",
]
PERSISTENCE_NAMES = [
    "registry_run", "wmi_subscription", "scheduled_task",
    "service_install", "systemd_user", "cron_at_reboot", "launchd_agent",
]

ALL_OUTPUT_HEADS = EVASION_MODULE_NAMES + PERSISTENCE_NAMES + ["sandbox_prob"]


def load_training_data() -> pd.DataFrame:
    """Load all training data sources and combine."""
    frames = []

    # Source 1: Synthetic data from Sigma rules
    synthetic_path = Path("training/data/synthetic.csv")
    if synthetic_path.exists():
        df = pd.read_csv(synthetic_path)
        frames.append(df)
        print(f"  Loaded {len(df)} synthetic samples")

    # Source 2: Real engagement data (add yours here)
    real_path = Path("training/data/real_engagements.csv")
    if real_path.exists():
        df = pd.read_csv(real_path)
        frames.append(df)
        print(f"  Loaded {len(df)} real engagement samples")

    if not frames:
        print("  No data found — generating minimal bootstrap data")
        frames.append(generate_bootstrap_data())

    return pd.concat(frames, ignore_index=True)


def generate_bootstrap_data() -> pd.DataFrame:
    """
    Minimal bootstrap: encode known EDR detection patterns as training samples.
    Based on public Sigma rules and ATT&CK detections.
    """
    rng = np.random.default_rng(42)
    N = 800
    rows = []

    EDR_NONE = 0; EDR_DEFENDER = 1; EDR_CS = 2; EDR_S1 = 3

    for _ in range(N):
        edr  = rng.choice([EDR_NONE, EDR_DEFENDER, EDR_CS, EDR_S1],
                          p=[0.2, 0.3, 0.3, 0.2])
        os_t = rng.choice([0, 1, 2], p=[0.6, 0.3, 0.1])
        hvci = int(edr == EDR_CS and rng.random() > 0.4)
        ram  = rng.choice([2, 4, 8, 16, 32], p=[0.05, 0.15, 0.4, 0.3, 0.1])
        proc = rng.integers(20, 150)
        upt  = rng.integers(1, 1440)
        hv   = int(rng.random() > 0.7)
        vgpu = int(rng.random() > 0.7)
        user = int(rng.random() > 0.95)

        row = {col: 0 for col in FEATURE_COLS}
        row.update({
            "os_type": os_t, "os_major": 11 if os_t == 0 else 6,
            "cpu_cores": rng.integers(1, 16),
            "hvci_enabled": hvci, "edr_vendor": edr,
            "edr_has_kernel_driver": int(edr in (EDR_CS, EDR_S1, EDR_DEFENDER)),
            "edr_network_filter": int(edr in (EDR_CS, EDR_S1)),
            "high_priority_edr_count": int(edr in (EDR_CS, EDR_S1, 4, 5, 6, 7, 8)),
            "amsi_enabled": int(os_t == 0),
            "powershell_version": 5 if os_t == 0 else 0,
            "bash_available": int(os_t in (1, 2)),
            "ram_gb": ram, "uptime_minutes": upt,
            "process_count": proc,
            "hypervisor_bit": hv, "virtual_gpu": vgpu,
            "sandbox_username": user,
        })

        # ── Detection labels (P(detected) per module) ──────────────────────
        # Encode known rules:
        # - interpreter_powershell: safe if AMSI off + Script Block off
        # - indirect_syscall: CS detects > 60% via HWBP monitoring
        # - registry_run: CS detects > 70% via behavioral ML
        # - scheduled_task: Defender detects > 80% (Behavior:Win32/Persistence.A!ml)

        # Sandbox label
        sandbox = int(ram <= 4 or proc < 25 or hv or vgpu or user)

        row.update({
            "label_interpreter_powershell":
                int(edr == EDR_CS and hvci and rng.random() > 0.6),
            "label_interpreter_bash":
                int(os_t == 1 and rng.random() > 0.85),
            "label_memory_only_exec":
                int(edr in (EDR_CS, EDR_S1) and rng.random() > 0.5),
            "label_hwbp_bypass":
                int(edr == EDR_CS and rng.random() > 0.3),
            "label_sleep_obfuscation":
                int(edr in (EDR_CS, EDR_S1) and rng.random() > 0.6),
            "label_ghost_stack":       int(rng.random() > 0.7),
            "label_header_stomp":      int(edr != EDR_NONE and rng.random() > 0.6),
            "label_indirect_syscall":  int(edr == EDR_CS and rng.random() > 0.4),
            "label_ppid_spoof":        int(edr != EDR_NONE and rng.random() > 0.5),
            "label_dotnet_in_process": int(edr == EDR_CS and rng.random() > 0.5),
            "label_bof_execution":     int(edr == EDR_CS and rng.random() > 0.4),
            "label_process_hollow":    int(edr != EDR_NONE and rng.random() > 0.4),
            "label_timing_evasion":    int(rng.random() > 0.8),
            "label_signature_evasion": int(edr != EDR_NONE and rng.random() > 0.6),
            "label_behavior_camouflage": int(rng.random() > 0.7),
            "label_token_theft":       int(edr in (EDR_CS, EDR_S1) and rng.random() > 0.4),
            "label_pool_party":        int(edr != EDR_NONE and rng.random() > 0.5),
            # Persistence
            "label_registry_run":      int(edr in (EDR_CS, EDR_S1) and rng.random() > 0.3),
            "label_wmi_subscription":  int(edr == EDR_CS and rng.random() > 0.5),
            "label_scheduled_task":    int(edr == EDR_DEFENDER and rng.random() > 0.2),
            "label_service_install":   int(edr != EDR_NONE and rng.random() > 0.4),
            "label_systemd_user":      int(os_t == 1 and rng.random() > 0.8),
            "label_cron_at_reboot":    int(os_t == 1 and rng.random() > 0.9),
            "label_launchd_agent":     int(os_t == 2 and rng.random() > 0.7),
            "label_sandbox_prob":      sandbox,
        })
        rows.append(row)

    return pd.DataFrame(rows)


def train_model(df: pd.DataFrame) -> dict:
    """Train one GBDT per output head. Returns dict of trained models."""
    X = df[FEATURE_COLS].values.astype(np.float32)
    models = {}

    label_cols = [f"label_{h}" for h in ALL_OUTPUT_HEADS]

    for head_name in ALL_OUTPUT_HEADS:
        col = f"label_{head_name}"
        if col not in df.columns:
            print(f"  SKIP {head_name} — no label column")
            continue

        y = df[col].values.astype(np.int32)
        X_tr, X_val, y_tr, y_val = train_test_split(X, y, test_size=0.2, random_state=42)

        params = {
            "objective":       "binary",
            "metric":          "binary_logloss",
            "num_leaves":      15,       # small → tiny model
            "n_estimators":    80,       # 80 trees per head
            "learning_rate":   0.08,
            "min_child_samples": 5,
            "feature_fraction": 0.8,
            "bagging_fraction": 0.8,
            "bagging_freq":    5,
            "verbose":         -1,
        }

        model = lgb.LGBMClassifier(**params)
        model.fit(X_tr, y_tr, eval_set=[(X_val, y_val)],
                  callbacks=[lgb.early_stopping(10, verbose=False)])

        val_auc = roc_auc_score(y_val, model.predict_proba(X_val)[:, 1])
        print(f"  {head_name:30s}  AUC={val_auc:.3f}  trees={model.n_estimators_}")
        models[head_name] = model

    return models


def export_to_rust_binary(models: dict, out_path: Path):
    """
    Serialize all trees to the compact binary format expected by inference.rs.
    Format documented in inference.rs header.
    """
    MAGIC         = 0x5A544C41
    VERSION       = 1
    N_FEATURES    = 52
    N_OUTPUTS     = len(ALL_OUTPUT_HEADS)
    LEAF_SENTINEL = 0xFFFFFFFF

    head_order = ALL_OUTPUT_HEADS
    n_trees_per_output = max(
        m.n_estimators_ for m in models.values()
    )

    buf = bytearray()

    # Header
    buf += struct.pack("<I", MAGIC)
    buf += struct.pack("<H", VERSION)
    buf += struct.pack("<H", N_FEATURES)
    buf += struct.pack("<I", N_OUTPUTS)
    buf += struct.pack("<I", n_trees_per_output)

    # Base scores (init_score / log-odds base)
    for head in head_order:
        m = models.get(head)
        if m is not None:
            dump_meta = m.booster_.dump_model()
            # LightGBM 4.x uses 'average_output', older uses 'objective'
            base = float(dump_meta.get("average_output",
                         dump_meta.get("init_score", 0.0)) or 0.0)
        else:
            base = 0.0
        buf += struct.pack("<f", base)

    # Trees (all outputs × all trees per output)
    for head in head_order:
        m = models.get(head)
        if m is None:
            # Pad with a trivial leaf tree (always returns 0.0)
            for _ in range(n_trees_per_output):
                buf += struct.pack("<I", 1)           # n_nodes
                buf += struct.pack("<IfIIf",
                    LEAF_SENTINEL, 0.0, 0, 0, 0.0)   # single leaf node
            continue

        dump = m.booster_.dump_model()
        tree_infos = dump["tree_info"][:n_trees_per_output]

        for tree_info in tree_infos:
            nodes = []
            _serialize_tree(tree_info["tree_structure"], nodes)
            buf += struct.pack("<I", len(nodes))
            for nd in nodes:
                # GBDTNode: feature_idx(u32), threshold(f32),
                #           left_child(u32), right_child(u32), leaf_value(f32)
                # LightGBM dump_model returns child indices as floats — cast to int
                buf += struct.pack("<IfIIf",
                    int(nd["feature_idx"]),
                    float(nd["threshold"]),
                    int(nd["left_child"]),
                    int(nd["right_child"]),
                    float(nd["leaf_value"]),
                )

        # Pad remaining tree slots with trivial leaf trees
        for _ in range(n_trees_per_output - len(tree_infos)):
            buf += struct.pack("<I", 1)           # n_nodes = 1
            # GBDTNode: LEAF_SENTINEL, thresh=0, left=0, right=0, leaf_val=0
            buf += struct.pack("<IfIIf",
                LEAF_SENTINEL, 0.0, 0, 0, 0.0)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(buf)
    print(f"\nDONE: Model exported: {out_path} ({len(buf)/1024:.1f} KB)")


def _serialize_tree(node, out_list):
    """Flatten LightGBM tree structure to array of GBDTNode dicts."""
    LEAF_SENTINEL = 0xFFFFFFFF
    idx = len(out_list)
    out_list.append(None)  # placeholder

    if "split_feature" in node:
        left_idx  = len(out_list)
        _serialize_tree(node["left_child"], out_list)
        right_idx = len(out_list)
        _serialize_tree(node["right_child"], out_list)

        out_list[idx] = {
            "feature_idx": node["split_feature"],
            "threshold":   float(node["threshold"]),
            "left_child":  left_idx,
            "right_child": right_idx,
            "leaf_value":  0.0,
        }
    else:
        out_list[idx] = {
            "feature_idx": LEAF_SENTINEL,
            "threshold":   0.0,
            "left_child":  0,
            "right_child": 0,
            "leaf_value":  float(node["leaf_value"]),
        }


if __name__ == "__main__":
    import os
    # Always write to the correct models directory regardless of cwd
    SCRIPT_DIR = Path(__file__).parent
    PROJECT_ROOT = SCRIPT_DIR.parent

    print("=== ZTL-AI GBDT Training Pipeline ===")
    print("")
    print("Loading training data...")
    df = load_training_data()
    print(f"Total samples: {len(df)}")
    print("")

    print("Training GBDT models (one per output head)...")
    models = train_model(df)

    out_path = PROJECT_ROOT / "src" / "ai" / "models" / "gbdt_v1.bin"
    print(f"\nExporting to {out_path}...")
    export_to_rust_binary(models, out_path)

    print("\nDONE. Run `cargo build --release` to embed the model.")
