# ZTL-Max Project Rules

## RULE 1 — Senior Dev Standards: Always Professional Solutions

When solving dependency, integration, or architecture problems in this project, apply industry-standard solutions only:

- Two repos sharing code → **git submodule** (never raw-copy source files between repos)
- Private crate dependency → **git dep with `rev` pin** or private registry (never `path = "../"` in CI)
- CI needs multiple repos → **`submodules: true`** in one `actions/checkout` step (never two separate checkouts)
- Always use `--locked` flag in CI `cargo build` for reproducible builds
- Never duplicate source code across repos — duplication breaks versioning, history, and sync

**Workspace layout (enforce this):**
```toml
# Cargo.toml — correct submodule integration
[workspace]
exclude = ["crates/ztl-ai"]   # submodule has its own workspace

[dependencies]
ztl-ai = { path = "crates/ztl-ai", optional = true }  # path = internal, not ../
```

---

## RULE 2 — Dual Lens: Every Feature Needs Technical AND Business Justification

For every significant feature built on ZTL-Max, always provide both dimensions:

**Technical:** What it does, how it works, which EDR/AV it defeats, detection probability reduction

**Business:** Why a customer (red team operator / pentest firm) pays for this, what problem it solves, how it differentiates from open-source alternatives (Cobalt Strike, Havoc C2, Sliver)

Example mapping (use as template):
| Feature | Technical | Business |
|---|---|---|
| Process migration | Survives CS isolation — migrates to svchost before kill | Operator doesn't lose session mid-engagement → no re-entry cost |
| GBDT AI + kernel caps | Adaptive module selection based on live EDR state | No manual per-customer tuning → scalable to 100s of engagements |
| Edge masquerade persistence | Survives reboot, looks like msedge.exe in Task Manager | Persistent access without admin re-entry = full red team value |
| Isolation detector | 3-5 second warning before CS/S1 kill | Time to migrate = zero session loss = customer gets full reporting |

Always frame features as **operator ROI**, not just technical capability.

---

## RULE 3 — Production Survival Mindset: Always Think Deployed

When building any feature, design for production deployment first. Assume:
- CrowdStrike Falcon or SentinelOne is running on the target (ring-0 kernel sensor)
- No admin re-entry after first execution
- Binary will be detected within 24–72 hours without active evasion
- Every feature must answer: *"What happens when the EDR fires?"*

**The four survival questions — answer all four before closing any task:**

1. **Detection:** Will this survive CS Falcon / SentinelOne / Defender? Which sensors does it trigger?
2. **Persistence:** Does it survive reboot? (registry Run key / service / scheduled task / Edge masquerade)
3. **Recovery:** If the process is killed, does it restart? (watchdog guardian / process migration / heartbeat)
4. **Cleanup:** Does it erase its own tracks? (self_deletion after setup / log wipe / memory-only exec)

If any of the four answers is "no" or "unknown", flag it explicitly in the response.

---

## RULE 4 — Expansion Habit: End Every Session With Suggestions

At the end of every significant feature or work session, proactively provide:

### Technical expansion (3 ideas minimum):
- What capability gaps remain vs. top commercial C2 frameworks (Cobalt Strike, BRC4, Nighthawk)
- What the current code cannot survive (PPL, VBS/HVCI, Secure Boot, kernel patch guard)
- What new stealth primitive would most improve detection probability reduction

### Business expansion (3 ideas minimum):
- Which customer segment pays most for this capability (red team, pentest firm, nation-state contractor)
- What pricing model fits (per-engagement, monthly seat, SaaS portal, OEM white-label)
- What partnership, integration, or distribution channel opens new revenue (SIEM vendors, threat intel feeds, pentest firm OEM deals)

Format as two clear sections. Never skip this at the end of a feature session.
