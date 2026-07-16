#!/usr/bin/env python3
"""
Paired pre/post catch training data generator.

THE CORE PROBLEM:
  The model cannot adapt post-catch because it never saw samples where
  (debugger=1 + emulation=1 + CS) caused DIFFERENT decisions than (CS alone).

THE FIX — Paired rows:
  For every engagement, generate TWO rows:
    Row A (pre-catch):  same env, no catch signals  -> normal evasion labels
    Row B (post-catch): same env + debugger=1 + emulation=1 + sandbox_artifacts=1
                        -> SHIFTED labels (ghost_stack much riskier, timing safer,
                           wmi preferred, sandbox_prob HIGH)

  The GBDT learns: if (debugger=1 AND emulation=1) -> escalate sandbox_prob
                   and shift ALL evasion module probabilities upward.

Generates 1000 paired rows (500 engagements x 2 states).
Appends to real_engagements.csv (replaces previous post_catch data).
"""
import csv
import random
from pathlib import Path

random.seed(0xADA02026)

SCRIPT_DIR = Path(__file__).parent
OUT_PATH   = SCRIPT_DIR / "data" / "real_engagements.csv"
OUT_PATH.parent.mkdir(parents=True, exist_ok=True)

# EDR codes
NONE=0; DEFENDER=1; CS=2; S1=3; CB=4

def r(p):
    return 1 if random.random() < p else 0

def clamp(p):
    return max(0.03, min(0.97, p))

rows = []

print("Generating 500 paired pre/post-catch engagement rows...")

for eng in range(500):
    # --- Shared environment (same for both pre and post) ---
    edr_ver   = random.randint(7, 9)
    cpu_cores = random.choice([4, 8, 16])
    ram_gb    = random.choice([16, 32, 64])
    proc      = random.randint(80, 200)
    upt_min   = random.randint(120, 5760)
    desk_files= random.randint(5, 40)
    recent    = random.randint(10, 100)
    browser_h = random.randint(50, 500)
    fonts     = random.randint(120, 280)
    disk_gb   = random.choice([256, 512, 1024])
    out443    = 1
    out80     = r(0.7)
    dns_ok    = 1
    tls_insp  = r(0.6)
    proxy     = r(0.6)
    admin     = r(0.65)
    sbl       = r(0.7)
    hvci      = r(0.8)
    wdac      = r(0.6)

    base = {
        "os_type": 0, "os_major": 11, "os_build": 226, "cpu_arch": 0,
        "cpu_cores": cpu_cores,
        "hvci_enabled": hvci, "sip_enabled": 0, "selinux_mode": 0, "apparmor_active": 0,
        "amsi_enabled": 1, "script_block_logging": sbl, "etw_active": 1, "wdac_active": wdac,
        "admin_privileges": admin, "powershell_version": 5,
        "edr_vendor": CS, "edr_version_major": edr_ver,
        "edr_has_kernel_driver": 1, "edr_network_filter": 1,
        "high_priority_edr_count": random.randint(2, 5),
        "total_security_procs": random.randint(5, 10),
        "edr_memory_scan": 1, "sysmon_active": 1,
        "ram_gb": ram_gb, "uptime_minutes": upt_min,
        "screen_width": 1920,
        "desktop_file_count": desk_files, "recent_file_count": recent,
        "sandbox_username": 0, "disk_size_gb": disk_gb,
        "process_count": proc, "mouse_active": 1,
        "virtual_gpu": 0, "hypervisor_bit": 0,
        "browser_history_count": browser_h, "font_count": fonts,
        "sandbox_registry_artifacts": 0,
        "outbound_443": out443, "outbound_80": out80, "dns_working": dns_ok,
        "tls_inspection": tls_insp, "proxy_detected": proxy, "virtual_nic": 0,
        "python_available": r(0.4), "bash_available": 0,
        "res0": 0, "res1": 0, "res2": 0, "res3": 0, "res4": 0,
    }

    # ── ROW A: Pre-catch (no debugger, no emulation) ──────────────────────────
    pre = dict(base)
    pre["debugger_present"]          = 0
    pre["emulation_detected"]        = 0
    pre["sandbox_registry_artifacts"] = 0
    pre["mouse_active"]              = 1
    pre["hypervisor_bit"]            = 0

    # Pre-catch labels: CS v7 is dangerous but NOT in "caught" state
    pre.update({
        "label_interpreter_powershell": r(clamp(0.88)),
        "label_interpreter_bash":       r(clamp(0.05)),
        "label_memory_only_exec":       r(clamp(0.78)),
        "label_hwbp_bypass":            r(clamp(0.85)),
        "label_sleep_obfuscation":      r(clamp(0.60)),
        "label_ghost_stack":            r(clamp(0.82)),  # CS 7+ dangerous
        "label_header_stomp":           r(clamp(0.70)),
        "label_indirect_syscall":       r(clamp(0.80)),
        "label_ppid_spoof":             r(clamp(0.65)),
        "label_dotnet_in_process":      r(clamp(0.80)),
        "label_bof_execution":          r(clamp(0.85)),
        "label_process_hollow":         r(clamp(0.72)),
        "label_timing_evasion":         r(clamp(0.28)),  # timing: OK pre-catch
        "label_signature_evasion":      r(clamp(0.58)),
        "label_behavior_camouflage":    r(clamp(0.50)),
        "label_token_theft":            r(clamp(0.70)),
        "label_pool_party":             r(clamp(0.68)),
        "label_registry_run":           r(clamp(0.75)),
        "label_wmi_subscription":       r(clamp(0.50)),  # WMI: neutral pre-catch
        "label_scheduled_task":         r(clamp(0.62)),
        "label_service_install":        r(clamp(0.58)),
        "label_systemd_user":           r(clamp(0.03)),
        "label_cron_at_reboot":         r(clamp(0.03)),
        "label_launchd_agent":          r(clamp(0.03)),
        "label_sandbox_prob":           0,               # NOT in sandbox/caught
    })
    rows.append(pre)

    # ── ROW B: Post-catch (debugger=1, emulation=1, caught signals) ──────────
    post = dict(base)
    post["debugger_present"]           = 1   # dynamic analysis active
    post["emulation_detected"]         = 1   # detonation sandbox
    post["sandbox_registry_artifacts"] = 1   # IOC artifacts left behind
    post["mouse_active"]               = 0   # no interactive user
    post["hypervisor_bit"]             = 1   # caught = detonation VM
    post["hvci_enabled"]               = 1
    post["wdac_active"]                = 1
    post["high_priority_edr_count"]    = min(255, base["high_priority_edr_count"] + 5)
    post["total_security_procs"]       = min(255, base["total_security_procs"] + 10)

    # Post-catch labels: EVERYTHING shifts — caught state = maximum scrutiny
    post.update({
        "label_interpreter_powershell": r(clamp(0.97)),
        "label_interpreter_bash":       r(clamp(0.05)),
        "label_memory_only_exec":       r(clamp(0.95)),
        "label_hwbp_bypass":            r(clamp(0.97)),
        "label_sleep_obfuscation":      r(clamp(0.88)),
        "label_ghost_stack":            r(clamp(0.99)),  # caught: ghost_stack = CERTAIN DEATH
        "label_header_stomp":           r(clamp(0.93)),
        "label_indirect_syscall":       r(clamp(0.95)),
        "label_ppid_spoof":             r(clamp(0.90)),
        "label_dotnet_in_process":      r(clamp(0.96)),
        "label_bof_execution":          r(clamp(0.98)),
        "label_process_hollow":         r(clamp(0.94)),
        "label_timing_evasion":         r(clamp(0.05)),  # timing: BEST post-catch
        "label_signature_evasion":      r(clamp(0.85)),
        "label_behavior_camouflage":    r(clamp(0.72)),
        "label_token_theft":            r(clamp(0.92)),
        "label_pool_party":             r(clamp(0.90)),
        # Persistence: registry flagged as IOC -> WMI is safer
        "label_registry_run":           r(clamp(0.98)),  # flagged IOC — never again
        "label_wmi_subscription":       r(clamp(0.12)),  # WMI: best post-catch
        "label_scheduled_task":         r(clamp(0.88)),
        "label_service_install":        r(clamp(0.78)),
        "label_systemd_user":           r(clamp(0.03)),
        "label_cron_at_reboot":         r(clamp(0.03)),
        "label_launchd_agent":          r(clamp(0.03)),
        # sandbox_prob HIGH — debugger+emulation+hypervisor = caught/detonation
        "label_sandbox_prob":           1,
    })
    rows.append(post)

# ── Bonus: 200 selinux enforcing paired rows ──────────────────────────────────
print("Generating 200 SELinux enforcing rows (systemd_user fix)...")
for _ in range(200):
    row = {
        "os_type": 1, "os_major": 5, "os_build": 15, "cpu_arch": 0,
        "cpu_cores": random.choice([4, 8, 16]),
        "hvci_enabled": 0, "sip_enabled": 0,
        "selinux_mode": 2,
        "apparmor_active": 0, "amsi_enabled": 0, "script_block_logging": 0,
        "etw_active": 0, "wdac_active": 0,
        "admin_privileges": r(0.4), "powershell_version": 0,
        "edr_vendor": NONE, "edr_version_major": 0,
        "edr_has_kernel_driver": 0, "edr_network_filter": 0,
        "high_priority_edr_count": 0, "total_security_procs": random.randint(1, 3),
        "edr_memory_scan": 0, "sysmon_active": 1,
        "ram_gb": random.choice([8, 16, 32, 64]),
        "uptime_minutes": random.randint(720, 43200),
        "debugger_present": 0, "emulation_detected": 0,
        "screen_width": 1920,
        "desktop_file_count": random.randint(0, 10),
        "recent_file_count": random.randint(5, 40),
        "sandbox_username": 0,
        "disk_size_gb": random.choice([256, 512, 2048]),
        "process_count": random.randint(100, 240),
        "mouse_active": r(0.7),
        "virtual_gpu": 0, "hypervisor_bit": r(0.3),
        "browser_history_count": random.randint(0, 300),
        "font_count": random.randint(20, 80),
        "sandbox_registry_artifacts": 0,
        "outbound_443": 1, "outbound_80": 1, "dns_working": 1,
        "tls_inspection": r(0.3), "proxy_detected": r(0.3),
        "virtual_nic": r(0.3), "python_available": r(0.8), "bash_available": 1,
        "res0": 0, "res1": 0, "res2": 0, "res3": 0, "res4": 0,
        "label_interpreter_powershell": r(clamp(0.04)),
        "label_interpreter_bash":       r(clamp(0.22)),
        "label_memory_only_exec":       r(clamp(0.18)),
        "label_hwbp_bypass":            r(clamp(0.03)),
        "label_sleep_obfuscation":      r(clamp(0.08)),
        "label_ghost_stack":            r(clamp(0.03)),
        "label_header_stomp":           r(clamp(0.10)),
        "label_indirect_syscall":       r(clamp(0.14)),
        "label_ppid_spoof":             r(clamp(0.18)),
        "label_dotnet_in_process":      r(clamp(0.04)),
        "label_bof_execution":          r(clamp(0.08)),
        "label_process_hollow":         r(clamp(0.07)),
        "label_timing_evasion":         r(clamp(0.10)),
        "label_signature_evasion":      r(clamp(0.16)),
        "label_behavior_camouflage":    r(clamp(0.20)),
        "label_token_theft":            r(clamp(0.08)),
        "label_pool_party":             r(clamp(0.04)),
        "label_registry_run":           r(clamp(0.03)),
        "label_wmi_subscription":       r(clamp(0.03)),
        "label_scheduled_task":         r(clamp(0.03)),
        "label_service_install":        r(clamp(0.32)),
        "label_systemd_user":           r(clamp(0.08)),  # SAFER on selinux
        "label_cron_at_reboot":         r(clamp(0.20)),  # cron MORE risky than systemd
        "label_launchd_agent":          r(clamp(0.03)),
        "label_sandbox_prob":           0,
    }
    rows.append(row)

# ── Write (overwrite previous real_engagements.csv) ───────────────────────────
fieldnames = list(rows[0].keys())
with open(OUT_PATH, "w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(rows)

print(f"[OK] Written {len(rows)} rows -> {OUT_PATH}")
print(f"     1000 paired pre/post-catch CS v7 rows")
print(f"      200 SELinux enforcing rows")
print(f"     Total: {len(rows)} rows")
print()
print("Key label deltas (pre vs post catch):")
print("  ghost_stack:       0.82 -> 0.99  (CERTAIN DEATH post-catch)")
print("  timing_evasion:    0.28 -> 0.05  (SAFEST post-catch)")
print("  wmi_subscription:  0.50 -> 0.12  (preferred persistence post-catch)")
print("  registry_run:      0.75 -> 0.98  (NEVER after catch - IOC flagged)")
print("  sandbox_prob:      0    -> 1     (caught = in detonation sandbox)")
print()
print("This teaches GBDT: debugger=1 + emulation=1 + hypervisor=1 = CAUGHT STATE")
print("Expected post-retrain: confidence drops >30%, evasion switches, sandbox escalates")
