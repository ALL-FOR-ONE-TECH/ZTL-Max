#!/usr/bin/env python3
"""
differential_training.py — Generate differential paired rows for GBDT retraining.

Motivation:
  Standard training data has rows sampled independently.
  Real engagements show: if module A was DETECTED → the environment flips to
  "alert state" and subsequent modules face 1.5–3x higher detection probability.

  Differential rows explicitly model this: for every "caught" row, we generate
  a paired "post-catch adapted" row showing which modules still succeed after
  the EDR has been alerted.

  This teaches the model: after detection, switch to timing_evasion / behavior_camouflage,
  avoid the module that was caught, and expect higher overall risk.

Output: differential_pairs.csv (1000 rows = 500 pre-catch + 500 post-catch)

Usage:
    python training/differential_training.py

Then retrain:
    python training/train_v2.py --extra-data training/data/differential_pairs.csv
"""
import numpy as np
import pandas as pd
from pathlib import Path

np.random.seed(2025)
N_PAIRS = 500  # 500 catch events → 1000 total rows

# Vendor constants
NONE=0; DEFENDER=1; CS=2; S1=3; CB=4; CYBEREASON=5; CYLANCE=6; ELASTIC=7; TRELLIX=8

# Match FEATURE_COLS from train_v2.py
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
    "res0", "res1", "res2", "res3", "res4",
]
assert len(FEATURE_COLS) == 52

ALL_LABEL_COLS = [f"label_{h}" for h in [
    "interpreter_powershell", "interpreter_bash", "memory_only_exec",
    "hwbp_bypass", "sleep_obfuscation", "ghost_stack", "header_stomp",
    "indirect_syscall", "ppid_spoof", "dotnet_in_process", "bof_execution",
    "process_hollow", "timing_evasion", "signature_evasion",
    "behavior_camouflage", "token_theft", "pool_party",
    "registry_run", "wmi_subscription", "scheduled_task",
    "service_install", "systemd_user", "cron_at_reboot", "launchd_agent",
    "sandbox_prob",
]]

def det(p): return int(np.random.random() < float(np.clip(p, 0.02, 0.97)))

def make_environment(edr_vendor, elevated=True, alert_state=False):
    """Generate a realistic Windows environment for the given EDR vendor."""
    has_kd      = int(edr_vendor in (CS, S1) and np.random.random() < 0.7)
    edr_netfilt = int(edr_vendor in (CS, S1, CB) and np.random.random() < 0.5)
    mem_scan    = int(edr_vendor in (CS, S1) and np.random.random() < 0.6)
    sysmon      = int(np.random.random() < 0.4)
    hvci        = int(np.random.random() < 0.3)
    amsi        = int(np.random.random() < 0.6)
    wdac        = int(hvci and np.random.random() < 0.4)
    tls_insp    = int(np.random.random() < 0.25)

    # In "alert state" (post-catch), EDR is heightened: memory scan, netfilter enabled
    if alert_state:
        mem_scan    = int(edr_vendor in (CS, S1, CB))   # all variants now scanning
        edr_netfilt = int(edr_vendor != NONE)            # network filter always on
        sysmon      = 1 if edr_vendor != NONE else sysmon

    return {
        "os_type": 0, "os_major": np.random.choice([10, 11]),
        "os_build": int(np.random.randint(19000, 26000)),
        "cpu_arch": 0, "cpu_cores": int(np.random.choice([4, 8, 16])),
        "hvci_enabled": hvci, "sip_enabled": 0, "selinux_mode": 0,
        "apparmor_active": 0, "amsi_enabled": amsi,
        "script_block_logging": int(np.random.random() < 0.3),
        "etw_active": 1, "wdac_active": wdac,
        "admin_privileges": int(elevated),
        "powershell_version": int(np.random.choice([5, 7])),
        "edr_vendor": edr_vendor,
        "edr_version_major": np.random.randint(5, 9) if edr_vendor != NONE else 0,
        "edr_has_kernel_driver": has_kd,
        "edr_network_filter": edr_netfilt,
        "high_priority_edr_count": int(edr_vendor != NONE),
        "total_security_procs": np.random.randint(1, 6) if edr_vendor != NONE else 1,
        "edr_memory_scan": mem_scan,
        "sysmon_active": sysmon,
        "ram_gb": int(np.random.choice([8, 16, 32], p=[0.2, 0.5, 0.3])),
        "uptime_minutes": int(np.random.randint(120, 50000)),
        "debugger_present": 0,
        "emulation_detected": 0,
        "screen_width": np.random.choice([1920, 2560]),
        "desktop_file_count": int(np.random.randint(5, 80)),
        "recent_file_count": int(np.random.randint(10, 200)),
        "sandbox_username": 0,
        "disk_size_gb": int(np.random.choice([256, 512, 1000])),
        "process_count": int(np.random.randint(80, 300)),
        "mouse_active": 1, "virtual_gpu": 0,
        "hypervisor_bit": int(np.random.random() < 0.1),
        "browser_history_count": int(np.random.randint(20, 500)),
        "font_count": int(np.random.randint(50, 200)),
        "sandbox_registry_artifacts": 0,
        "outbound_443": 1, "outbound_80": 1, "dns_working": 1,
        "tls_inspection": tls_insp,
        "proxy_detected": int(np.random.random() < 0.2),
        "virtual_nic": 0,
        "python_available": int(np.random.random() < 0.4),
        "bash_available": 0,
        "res0": 0, "res1": 0, "res2": 0, "res3": 0, "res4": 0,
    }

def make_labels(env, is_post_catch=False):
    """
    Generate detection labels for a given environment.

    Key differential: post_catch rows have HIGHER detection probability
    for aggressive modules (process_hollow, memory_only_exec, bof_execution)
    but SAME probability for passive modules (timing_evasion, behavior_camouflage).
    This teaches the model: after catch, pivot to passive techniques.
    """
    v   = env["edr_vendor"]
    kd  = env["edr_has_kernel_driver"]
    ms  = env["edr_memory_scan"]
    nf  = env["edr_network_filter"]
    hvci= env["hvci_enabled"]
    amsi= env["amsi_enabled"]
    sysmon = env["sysmon_active"]
    tls = env["tls_inspection"]
    admin = env["admin_privileges"]

    # Alert-state multiplier: post-catch, EDR has heightened sensitivity
    alm = 1.5 if is_post_catch else 1.0  # 50% higher detection prob when alerted

    p_ps   = min(0.97, (0.05 + 0.50*int(v==1 and amsi) + 0.20*int(v==CS) + 0.15*env["script_block_logging"]) * alm)
    p_bash = 0.05  # Windows: bash not applicable
    p_mem  = min(0.97, (0.05 + 0.35*ms + 0.25*int(v==CS) + 0.15*int(v==S1) + 0.10*kd) * alm)
    p_hwbp = min(0.97, (0.05 + 0.40*int(v in(CS,S1)) + 0.20*kd + 0.10*hvci) * alm)
    p_sleep= min(0.97, (0.05 + 0.40*kd + 0.25*int(v==CS) + 0.15*int(v==S1) + 0.10*ms) * (alm * 0.6))  # sleep less affected
    p_ghost= min(0.97, (0.08 + 0.55*int(v==CS and env["edr_version_major"]>=7) + 0.25*int(v==S1 and kd)) * alm)
    p_hdr  = min(0.97, (0.05 + 0.35*ms + 0.20*int(v==CS) + 0.15*int(v==S1) + 0.10*kd) * alm)
    p_inds = min(0.97, (0.05 + 0.55*int(v==CS) + 0.20*int(v==S1) + 0.15*hvci + 0.10*int(env["wdac_active"])) * alm)
    p_ppid = min(0.97, (0.10 + 0.40*int(v==CS) + 0.30*int(v==S1) + 0.15*int(v==CB) + 0.10*sysmon) * alm)
    p_dotnet=min(0.97, (0.05 + 0.50*int(v==CS and amsi) + 0.20*int(v==S1) + 0.15*amsi) * alm)
    p_bof  = min(0.97, (0.05 + 0.55*int(v==CS) + 0.25*ms + 0.10*int(v==S1)) * alm)
    p_holl = min(0.97, (0.05 + 0.35*kd + 0.25*int(v==CS) + 0.20*int(v==S1) + 0.10*ms) * alm)

    # Passive techniques: less affected by alert state — key learning signal
    p_time = max(0.03, 0.05 + 0.10*int(v in(CS,S1)))   # NOT multiplied by alm
    p_sig  = min(0.97, (0.05 + 0.35*int(v==CS) + 0.25*int(v==S1) + 0.15*int(v==1)) * alm)
    p_beh  = max(0.05, 0.08 + 0.15*int(tls and v!=NONE) + 0.05*sysmon)   # NOT multiplied by alm
    p_tok  = min(0.97, (0.05 if not admin else (0.10 + 0.50*int(v in(CS,S1)) + 0.20*kd)) * alm)
    p_pool = min(0.97, (0.05 + 0.40*int(v==CS and kd) + 0.25*int(v==S1 and kd) + 0.10*ms) * alm)

    # Persistence (less affected by alert state unless sysmon is active)
    p_reg  = min(0.97, (0.05 + 0.60*int(v==CS) + 0.40*int(v==S1) + 0.20*sysmon) * (alm if is_post_catch else 1.0))
    p_wmi  = min(0.97, (0.05 + 0.45*int(v==CS) + 0.25*int(v==S1) + 0.10*sysmon) * 1.0)  # WMI less flagged
    p_sched= min(0.97, (0.05 + 0.70*int(v==1) + 0.30*int(v==CS) + 0.25*sysmon))
    p_svc  = min(0.97, (0.05 + 0.55*int(v==CS) + 0.35*int(v in(S1,CB)) + 0.20*int(not admin) + 0.15*env["wdac_active"]) * alm)
    p_sysd = 0.03  # Windows: not applicable
    p_cron = 0.03  # Windows: not applicable
    p_launchd = 0.03  # Windows: not applicable

    is_sb = int(env["ram_gb"] <= 4 or env["process_count"] < 28
                or env["hypervisor_bit"] or env["virtual_gpu"]
                or env["sandbox_username"] or env["uptime_minutes"] < 10)

    return {
        "label_interpreter_powershell": det(p_ps),
        "label_interpreter_bash":       det(p_bash),
        "label_memory_only_exec":       det(p_mem),
        "label_hwbp_bypass":            det(p_hwbp),
        "label_sleep_obfuscation":      det(p_sleep),
        "label_ghost_stack":            det(p_ghost),
        "label_header_stomp":           det(p_hdr),
        "label_indirect_syscall":       det(p_inds),
        "label_ppid_spoof":             det(p_ppid),
        "label_dotnet_in_process":      det(p_dotnet),
        "label_bof_execution":          det(p_bof),
        "label_process_hollow":         det(p_holl),
        "label_timing_evasion":         det(p_time),
        "label_signature_evasion":      det(p_sig),
        "label_behavior_camouflage":    det(p_beh),
        "label_token_theft":            det(p_tok),
        "label_pool_party":             det(p_pool),
        "label_registry_run":           det(p_reg),
        "label_wmi_subscription":       det(p_wmi),
        "label_scheduled_task":         det(p_sched),
        "label_service_install":        det(p_svc),
        "label_systemd_user":           det(p_sysd),
        "label_cron_at_reboot":         det(p_cron),
        "label_launchd_agent":          det(p_launchd),
        "label_sandbox_prob":           is_sb,
    }

print(f"Generating {N_PAIRS*2} differential pairs ({N_PAIRS} pre-catch + {N_PAIRS} post-catch)...")

rows = []
edr_dist = [NONE, DEFENDER, CS, S1, CB, CYBEREASON]
edr_weights = [0.10, 0.15, 0.35, 0.20, 0.10, 0.10]

for i in range(N_PAIRS):
    edr = int(np.random.choice(edr_dist, p=edr_weights))
    elevated = np.random.random() < 0.55

    # PRE-CATCH: normal operation
    env_pre  = make_environment(edr, elevated=elevated, alert_state=False)
    lbl_pre  = make_labels(env_pre, is_post_catch=False)
    rows.append({**env_pre, **lbl_pre})

    # POST-CATCH: same environment but EDR is now in alert state
    env_post = make_environment(edr, elevated=elevated, alert_state=True)
    lbl_post = make_labels(env_post, is_post_catch=True)
    rows.append({**env_post, **lbl_post})

df = pd.DataFrame(rows)
expected = FEATURE_COLS + ALL_LABEL_COLS
assert set(df.columns) == set(expected), f"Column mismatch: {set(df.columns) ^ set(expected)}"
df = df[expected]

out_path = Path(__file__).parent / "data" / "differential_pairs.csv"
out_path.parent.mkdir(parents=True, exist_ok=True)
df.to_csv(out_path, index=False)

print(f"Generated: {out_path}  ({len(df)} rows, {len(df.columns)} columns)")
print("\nKey differential signal (post-catch should have HIGHER detection):")
for col in ["label_memory_only_exec", "label_process_hollow", "label_bof_execution",
            "label_timing_evasion", "label_behavior_camouflage"]:
    pre  = df.iloc[0::2][col].mean()
    post = df.iloc[1::2][col].mean()
    diff = post - pre
    print(f"  {col[6:]:<30}  pre={pre:.3f}  post={post:.3f}  Δ={diff:+.3f}", 
          "← ✓ alert state higher" if diff > 0.05 else ("← ✓ passive, stable" if abs(diff) < 0.05 else "← WARN"))

print("\nRun: python training/train_v2.py --extra-data training/data/differential_pairs.csv")
