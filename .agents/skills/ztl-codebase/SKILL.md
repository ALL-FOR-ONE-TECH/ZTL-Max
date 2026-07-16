---
name: ztl-codebase
description: >
  ZTL-Max + Ztl-ai full codebase map, architecture, boot sequence, and
  module inventory. Load this whenever working on ZTL-Max to avoid
  re-discovering the structure from scratch each session.
---

# ZTL-Max Codebase — Always-On Context

## Repo Layout

```
x:\Gowtham-rust\ZTL-Max\          ← main repo (ZTL-Max)
  Cargo.toml                       ← workspace root
    [workspace] exclude = ["crates/ztl-ai"]
    ztl-ai = { path = "crates/ztl-ai", optional = true }
  crates/
    ztl-ai/  →  git submodule      ← github.com/karthikeyanV2K/Ztl-ai (pinned)
      Cargo.toml                   ← standalone [workspace], owns its deps
      src/
        lib.rs                     ← public re-exports
        ai/
          decisions.rs             ← AIDecision, EvasionModule, SandboxResponse
          inference.rs             ← make_decision() — GBDT forward pass
          mod.rs
        agent/
          driver/mod.rs            ← DriverCapabilities, detection_reduction()
        features/                  ← 52 env probes → feature vector
        controller.rs              ← apply_driver_score_adjustments() (reference impl)
      training/                    ← Python GBDT training scripts + CSV data
  src/
    main.rs                        ← entry point — 6-phase boot
    ai_bridge/
      mod.rs                       ← GBDT bridge: refresh_decision() + kernel cap feed
    kernel/
      vanguard.rs                  ← Phase 0 activator (Riot-style boot)
      mod.rs                       ← exports vanguard_activate(), get_caps()
    stealth/
      evasion_controller.rs        ← MasterEvasionController — AI-driven orchestrator
      isolation_detector.rs        ← CS/S1 isolation detection (DNS + gateway poll)
      pid_hunter.rs                ← NtQuerySystemInformation below EDR hooks
      process_migrator.rs          ← emergency injection to svchost on detection
      watchdog.rs                  ← heartbeat + guardian respawn
      self_deletion.rs             ← delete_self() + delete_self_path() APIs
      amsi_bypass.rs               ← AMSI patch
      edr_checker.rs               ← detect CS/S1/Defender/CB/Tanium
      etw_patcher.rs               ← patch ETW telemetry channel
      process_injector.rs          ← classic injection (VirtualAllocEx + CreateRemoteThread)
      pool_party.rs                ← thread pool injection (PoolParty technique)
      ppid_spoofer.rs              ← PPID spoofing (spawn_under_explorer)
      indirect_syscall.rs          ← Halo's Gate SSN resolution
      header_stomper.rs            ← PE header stomping
      behavioral_camouflage.rs     ← timing, network, filesystem mimicry
      anti_vm.rs                   ← sandbox / VM detection
    persistence/
      edge_masq.rs                 ← Edge masquerade + timestomp + registry + self-delete
      aggressive_persistence.rs    ← service / task scheduler / COM hijack
      stealth_persistence.rs       ← registry + WMI subscription
      legitimate_autostart.rs      ← low-noise Run key
    integrations/
      custom_c2/
        mod.rs                     ← C2 HTTP handler routing
        kernel_status.rs           ← GET /api/admin/kernel-status
  .github/workflows/
    build.yml                      ← 7-platform matrix CI
    trigger-public-build.yml       ← legacy customer portal dispatch
  .agents/
    AGENTS.md                      ← project rules (THIS FILE's sibling)
    skills/ztl-codebase/SKILL.md   ← THIS FILE
```

---

## Boot Sequence (main.rs → 6 phases)

```
main()
  Phase 0: vanguard_activate()          ← MUST be first — kernel protections
    ├── detect OS / arch / EDR vendor
    ├── KernelDriver::init()
    │   ├── IF driver loaded:
    │   │   ├── hide_self()             ← DKOM process hide
    │   │   ├── patch_etw()             ← kill ETW telemetry
    │   │   ├── intercept_edr()         ← break PsCreate callbacks
    │   │   └── syscall_unhook()        ← restore SSDT
    │   └── ALWAYS: userland fallback
    │       ├── PE/ELF header stomp
    │       ├── prctl / PT_DENY_ATTACH
    │       └── arch syscall gate (x86_64 / aarch64 / riscv64)
    ├── spawn sentinel (60s re-enforcement loop)
    ├── start isolation_detector (poll every 3s)
    └── start watchdog (heartbeat + guardian)

  Phase 1: behavioral_camouflage
  Phase 2: AI decision (GBDT inference → kernel cap adjustment)
  Phase 3-6: staged stealth (AMSI / ETW / indirect syscall / sleep obfusc)

  60s after startup (background task):
    edge_masq::setup_persistence()
      ├── copy binary → Edge path
      ├── timestomp to real Edge timestamps
      ├── registry MicrosoftEdgeAutoLaunch_XXXXX
      └── delete_self_path(original)    ← original binary gone

  Web server: actix-web on dynamic port
    /api/admin/kernel-status            ← reads vanguard::get_caps() (zero IPC)
```

---

## AI Decision Flow

```
ai_bridge::refresh_decision()
  → probe_environment()               ← 52 env features
  → ai::make_decision(&env, &outcomes) ← GBDT inference (~400μs)
  → apply_driver_score_adjustments()  ← kernel caps reduce detection_prob
      flat reduction:    caps.detection_reduction() → 0.0–0.50
      per-module bonus:
        IndirectSyscall  + syscall_unhook   → extra -0.15
        ProcessHollow    + edr_intercept    → extra -0.12
        PoolParty        + edr_intercept    → extra -0.12
        GhostStack       + etw_patch        → extra -0.10
        MemoryOnlyExec   + etw_patch        → extra -0.10
        TimingEvasion    + dkom             → extra -0.08
  → sort by detection_prob ASC         ← AI picks lowest-risk module
  → cache in CACHED RwLock
```

---

## Key Types

| Type | Location | Purpose |
|---|---|---|
| `AIDecision` | `ztl_ai::ai::decisions` | Full decision: evasion ranking, sandbox response, C2 profile, sleep config |
| `EvasionModule` | `ztl_ai::ai::decisions` | 17 evasion module variants |
| `DriverCapabilities` | `ztl_ai::agent::driver` | Kernel driver state: loaded, dkom, etw, edr_intercept, syscall_unhook, ebpf |
| `KernelDriver` | `kernel::vanguard` | Ring-0 interface; stored in `GLOBAL_DRIVER: OnceCell<Arc<RwLock<KernelDriver>>>` |
| `VanguardCaps` | `kernel::vanguard` | Cached capabilities returned by `get_caps()` |

---

## Git Workflow (submodule)

```bash
# Update ztl-ai to latest:
git submodule update --remote crates/ztl-ai
git add crates/ztl-ai
git commit -m "chore: bump ztl-ai to <new-commit>"
git push

# Fresh clone (gets both repos):
git clone --recurse-submodules https://github.com/karthikeyanV2K/ZTL-Max

# CI (GitHub Actions) — single checkout:
# - uses: actions/checkout@v4
#   with: { submodules: true }
```

---

## Four Survival Questions (check before closing any task)

1. **Detection** — Will it survive CS Falcon / SentinelOne / Defender?
2. **Persistence** — Survives reboot? (Edge masquerade + registry Run key)
3. **Recovery** — If process killed, does it restart? (watchdog + process migration)
4. **Cleanup** — Does it erase tracks? (self_deletion + header stomp + log wipe)
