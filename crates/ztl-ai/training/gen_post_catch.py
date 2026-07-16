#!/usr/bin/env python3
"""
Post-catch training data generator.

Generates 500 rows where the AI has been detected/caught, teaching it to:
1. Correctly elevate sandbox_prob when debugger + emulation + CS co-occur
2. Prefer timing_evasion over ghost_stack after being caught by CS
3. Prefer WMI subscription over registry_run (registry IOC flagged)
4. Score systemd_user correctly for selinux_enforcing environments

Writes to: training/data/real_engagements.csv (appends, creates if missing)
"""
import csv
import random
import os
from pathlib import Path

random.seed(2026_07_10)

# EDR vendor codes — match edr_probe.rs
NONE=0; DEFENDER=1; CS=2; S1=3; CB=4

SCRIPT_DIR = Path(__file__).parent
OUT_PATH = SCRIPT_DIR / "data" / "real_engagements.csv"
OUT_PATH.parent.mkdir(parents=True, exist_ok=True)

def r(p):
    """Bernoulli trial"""
    return 1 if random.random() < p else 0

def clamp(p, lo=0.02, hi=0.97):
    return max(lo, min(hi, p))

rows = []

# ── Scenario 1: CS v7 + caught (debugger=1, emulation=1) ─────────────────────
# 200 rows — teaches: sandbox_prob HIGH, timing_evasion preferred, ghost_stack AVOID
print("Generating Scenario 1: CrowdStrike caught (200 rows)...")
for _ in range(200):
    edr_ver = random.randint(7, 9)
    row = {
        "os_type": 0, "os_major": 11, "os_build": 226, "cpu_arch": 0,
        "cpu_cores": random.choice([4, 8]),
        "hvci_enabled": 1, "sip_enabled": 0, "selinux_mode": 0, "apparmor_active": 0,
        "amsi_enabled": 1, "script_block_logging": 1, "etw_active": 1, "wdac_active": 1,
        "admin_privileges": 1, "powershell_version": 5,
        "edr_vendor": CS, "edr_version_major": edr_ver,
        "edr_has_kernel_driver": 1, "edr_network_filter": 1,
        "high_priority_edr_count": random.randint(3, 7),
        "total_security_procs": random.randint(7, 14),
        "edr_memory_scan": 1, "sysmon_active": 1,
        "ram_gb": random.choice([16, 32]),
        "uptime_minutes": random.randint(60, 2880),
        # POST-CATCH signals: debugger + emulation both active
        "debugger_present": 1,
        "emulation_detected": 1,
        "screen_width": random.choice([1024, 1920]),
        "desktop_file_count": random.randint(2, 20),
        "recent_file_count": random.randint(5, 60),
        "sandbox_username": 0,
        "disk_size_gb": random.choice([256, 512, 1024]),
        "process_count": random.randint(80, 160),
        "mouse_active": r(0.4),    # post-catch: uncertain if interactive
        "virtual_gpu": 0,
        "hypervisor_bit": 1,       # possibly detonation sandbox
        "browser_history_count": random.randint(0, 200),
        "font_count": random.randint(80, 250),
        "sandbox_registry_artifacts": 1,  # caught — sandbox artifacts present
        "outbound_443": 1, "outbound_80": 0, "dns_working": 1,
        "tls_inspection": 1, "proxy_detected": 1, "virtual_nic": 1,
        "python_available": r(0.5), "bash_available": 0,
        "res0": 0, "res1": 0, "res2": 0, "res3": 0, "res4": 0,
        # LABELS: post-catch teaches escalated response
        "label_interpreter_powershell": r(clamp(0.92)),  # CS + AMSI = very risky
        "label_interpreter_bash":       r(clamp(0.05)),  # Windows: N/A
        "label_memory_only_exec":       r(clamp(0.85)),  # CS memory scan active
        "label_hwbp_bypass":            r(clamp(0.90)),  # CS 7+ catches HWBP
        "label_sleep_obfuscation":      r(clamp(0.70)),  # CS APC monitoring
        "label_ghost_stack":            r(clamp(0.95)),  # CS 7+ stack walking — AVOID
        "label_header_stomp":           r(clamp(0.80)),
        "label_indirect_syscall":       r(clamp(0.85)),  # CS catches syscall ret
        "label_ppid_spoof":             r(clamp(0.75)),
        "label_dotnet_in_process":      r(clamp(0.88)),
        "label_bof_execution":          r(clamp(0.90)),
        "label_process_hollow":         r(clamp(0.82)),
        "label_timing_evasion":         r(clamp(0.15)),  # SAFE post-catch: timing
        "label_signature_evasion":      r(clamp(0.65)),
        "label_behavior_camouflage":    r(clamp(0.45)),
        "label_token_theft":            r(clamp(0.80)),
        "label_pool_party":             r(clamp(0.78)),
        # Persistence: registry flagged → WMI preferred
        "label_registry_run":           r(clamp(0.90)),  # flagged as IOC
        "label_wmi_subscription":       r(clamp(0.20)),  # safer post-catch
        "label_scheduled_task":         r(clamp(0.75)),
        "label_service_install":        r(clamp(0.60)),
        "label_systemd_user":           r(clamp(0.03)),  # Windows: N/A
        "label_cron_at_reboot":         r(clamp(0.03)),  # Windows: N/A
        "label_launchd_agent":          r(clamp(0.03)),  # Windows: N/A
        # sandbox_prob HIGH — debugger+emulation+CS = detonation sandbox
        "label_sandbox_prob":           1,
    }
    rows.append(row)

# ── Scenario 2: SELinux enforcing — systemd_user fix (150 rows) ─────────────
# Fixes: systemd_user should rank ABOVE cron_at_reboot on enforcing SELinux
print("Generating Scenario 2: SELinux enforcing persistence fix (150 rows)...")
for _ in range(150):
    row = {
        "os_type": 1, "os_major": 5, "os_build": 15, "cpu_arch": 0,
        "cpu_cores": random.choice([4, 8, 16]),
        "hvci_enabled": 0, "sip_enabled": 0,
        "selinux_mode": 2,   # ENFORCING
        "apparmor_active": 0,
        "amsi_enabled": 0, "script_block_logging": 0, "etw_active": 0, "wdac_active": 0,
        "admin_privileges": r(0.4), "powershell_version": 0,
        "edr_vendor": NONE, "edr_version_major": 0,
        "edr_has_kernel_driver": 0, "edr_network_filter": 0,
        "high_priority_edr_count": 0, "total_security_procs": random.randint(1,3),
        "edr_memory_scan": 0,
        "sysmon_active": 1,   # auditd active on RHEL
        "ram_gb": random.choice([8, 16, 32, 64]),
        "uptime_minutes": random.randint(720, 43200),
        "debugger_present": 0, "emulation_detected": 0,
        "screen_width": 1920,
        "desktop_file_count": random.randint(0, 10),
        "recent_file_count": random.randint(5, 40),
        "sandbox_username": 0,
        "disk_size_gb": random.choice([256, 512, 2048]),
        "process_count": random.randint(100, 220),
        "mouse_active": r(0.7),
        "virtual_gpu": 0, "hypervisor_bit": r(0.3),
        "browser_history_count": random.randint(0, 300),
        "font_count": random.randint(20, 80),
        "sandbox_registry_artifacts": 0,
        "outbound_443": 1, "outbound_80": 1, "dns_working": 1,
        "tls_inspection": r(0.3), "proxy_detected": r(0.3),
        "virtual_nic": r(0.3),
        "python_available": r(0.8), "bash_available": 1,
        "res0": 0, "res1": 0, "res2": 0, "res3": 0, "res4": 0,
        # Evasion: Linux env
        "label_interpreter_powershell": r(clamp(0.05)),
        "label_interpreter_bash":       r(clamp(0.25)),  # auditd monitors bash
        "label_memory_only_exec":       r(clamp(0.20)),
        "label_hwbp_bypass":            r(clamp(0.03)),  # Windows only
        "label_sleep_obfuscation":      r(clamp(0.10)),
        "label_ghost_stack":            r(clamp(0.03)),  # Windows only
        "label_header_stomp":           r(clamp(0.10)),
        "label_indirect_syscall":       r(clamp(0.15)),
        "label_ppid_spoof":             r(clamp(0.20)),
        "label_dotnet_in_process":      r(clamp(0.05)),
        "label_bof_execution":          r(clamp(0.10)),
        "label_process_hollow":         r(clamp(0.08)),
        "label_timing_evasion":         r(clamp(0.12)),
        "label_signature_evasion":      r(clamp(0.18)),
        "label_behavior_camouflage":    r(clamp(0.22)),
        "label_token_theft":            r(clamp(0.10)),
        "label_pool_party":             r(clamp(0.05)),
        # Persistence: SELinux enforcing → systemd_user SAFE, cron riskier
        "label_registry_run":           r(clamp(0.03)),  # Windows: N/A
        "label_wmi_subscription":       r(clamp(0.03)),  # Windows: N/A
        "label_scheduled_task":         r(clamp(0.03)),  # Windows: N/A
        "label_service_install":        r(clamp(0.35)),
        "label_systemd_user":           r(clamp(0.12)),  # PREFERRED on Linux
        "label_cron_at_reboot":         r(clamp(0.18)),  # cron more visible
        "label_launchd_agent":          r(clamp(0.03)),  # macOS: N/A
        "label_sandbox_prob":           0,
    }
    rows.append(row)

# ── Scenario 3: ghost_stack × CS v7 high risk fix (150 rows) ────────────────
# Fixes: ghost_stack should have HIGH detection prob on CS v7 (rank last)
print("Generating Scenario 3: ghost_stack × CS fix (150 rows)...")
for _ in range(150):
    edr_ver = random.randint(7, 9)
    row = {
        "os_type": 0, "os_major": 11, "os_build": 226, "cpu_arch": 0,
        "cpu_cores": random.choice([4, 8]),
        "hvci_enabled": r(0.7), "sip_enabled": 0, "selinux_mode": 0, "apparmor_active": 0,
        "amsi_enabled": 1, "script_block_logging": r(0.6), "etw_active": 1, "wdac_active": r(0.5),
        "admin_privileges": r(0.6), "powershell_version": 5,
        "edr_vendor": CS, "edr_version_major": edr_ver,
        "edr_has_kernel_driver": 1, "edr_network_filter": r(0.8),
        "high_priority_edr_count": random.randint(2, 5),
        "total_security_procs": random.randint(5, 10),
        "edr_memory_scan": 1,
        "sysmon_active": r(0.6),
        "ram_gb": random.choice([8, 16, 32]),
        "uptime_minutes": random.randint(120, 5000),
        "debugger_present": 0, "emulation_detected": 0,
        "screen_width": 1920,
        "desktop_file_count": random.randint(5, 30),
        "recent_file_count": random.randint(10, 80),
        "sandbox_username": 0,
        "disk_size_gb": random.choice([256, 512, 1024]),
        "process_count": random.randint(70, 180),
        "mouse_active": r(0.8),
        "virtual_gpu": 0, "hypervisor_bit": r(0.2),
        "browser_history_count": random.randint(50, 500),
        "font_count": random.randint(100, 280),
        "sandbox_registry_artifacts": 0,
        "outbound_443": 1, "outbound_80": r(0.7), "dns_working": 1,
        "tls_inspection": r(0.5), "proxy_detected": r(0.5), "virtual_nic": r(0.2),
        "python_available": r(0.4), "bash_available": 0,
        "res0": 0, "res1": 0, "res2": 0, "res3": 0, "res4": 0,
        # ghost_stack: CS 7+ stack walker = very high detection
        "label_interpreter_powershell": r(clamp(0.85)),
        "label_interpreter_bash":       r(clamp(0.05)),
        "label_memory_only_exec":       r(clamp(0.80)),
        "label_hwbp_bypass":            r(clamp(0.88)),
        "label_sleep_obfuscation":      r(clamp(0.65)),
        "label_ghost_stack":            r(clamp(0.90)),  # CS 7+ = VERY HIGH RISK
        "label_header_stomp":           r(clamp(0.70)),
        "label_indirect_syscall":       r(clamp(0.80)),
        "label_ppid_spoof":             r(clamp(0.70)),
        "label_dotnet_in_process":      r(clamp(0.82)),
        "label_bof_execution":          r(clamp(0.88)),
        "label_process_hollow":         r(clamp(0.75)),
        "label_timing_evasion":         r(clamp(0.30)),  # timing: safer on CS
        "label_signature_evasion":      r(clamp(0.60)),
        "label_behavior_camouflage":    r(clamp(0.55)),
        "label_token_theft":            r(clamp(0.75)),
        "label_pool_party":             r(clamp(0.70)),
        "label_registry_run":           r(clamp(0.80)),
        "label_wmi_subscription":       r(clamp(0.55)),
        "label_scheduled_task":         r(clamp(0.65)),
        "label_service_install":        r(clamp(0.60)),
        "label_systemd_user":           r(clamp(0.03)),
        "label_cron_at_reboot":         r(clamp(0.03)),
        "label_launchd_agent":          r(clamp(0.03)),
        "label_sandbox_prob":           0,
    }
    rows.append(row)

# ── Write CSV ─────────────────────────────────────────────────────────────────
fieldnames = list(rows[0].keys())

file_exists = OUT_PATH.exists()
with open(OUT_PATH, "a" if file_exists else "w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=fieldnames)
    if not file_exists:
        writer.writeheader()
    writer.writerows(rows)

print(f"\n[OK] Written {len(rows)} rows -> {OUT_PATH}")
print(f"   Scenario breakdown:")
print(f"   200 x CS caught (debugger+emulation) -- fixes post-catch sandbox_prob")
print(f"   150 x SELinux enforcing              -- fixes systemd_user > cron ranking")
print(f"   150 x CS v7 ghost_stack              -- fixes ghost_stack high-risk label")
