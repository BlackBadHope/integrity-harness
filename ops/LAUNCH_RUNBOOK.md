# Integrity Harness — 7-Day Clean-Room Launch Runbook

## Day 0 (Before Touching Anything)
- Sleep first. Never push public releases or sign legal templates while sleep-deprived.

## Day 1–2: Clean-Room Repo & PyPI Consolidation
1. Run fail-closed OPSEC gate:
   `python3 ops/clean_room_export.py .`
2. Run full verification suite:
   `cd waveproof && python3 -m unittest discover -s tests -v`
3. Initialize fresh orphan Git repo in UTC:
   `TZ=UTC git init -b main && git add . && git commit -S -m "Release integrity-harness v1.0.0"`
4. Publish `integrity-harness==1.0.0` to PyPI via **OIDC Trusted Publishing** (GitHub Actions) + Sigstore attestation.
5. Mark legacy fragmented PyPI packages (`evidence-gate`, `integrity-evidence-gate`, `agent-token-forensics`, `agent-killswitch`, `integrity-web-gate`) as deprecated pointing to `integrity-harness`.

## Day 3–4: Authorship Priority Chain (Prior Art)
1. Tag release and hash artifacts:
   `git tag -s v1.0.0 -m "v1.0.0"`
   `sha256sum Cloud_Stateless_Worker_Waves_v5.1.pdf integrity-harness-combat-pack-v1.0.0.zip > SHA256SUMS.txt`
2. Stamp `SHA256SUMS.txt` with **OpenTimestamps** (`ots stamp SHA256SUMS.txt`).
3. Upload camera-ready PDF + clean-room archive to **Zenodo** (mint immutable CERN DOI).
4. Submit to **arXiv** citing the Zenodo DOI and GitHub release tag.

## Day 5–6: Deploy `integrityharness.dev` (4 Routes)
- Deploy `site/` as static assets on Cloudflare Pages or GitHub Pages.
- Verify all 4 routes: `/`, `/spec/`, `/paper/` (calculator), `/audit/` (client-side JSONL analyzer).

## Day 7: Async-First B2B Rails & Outreach
- Payment rails: Ukrainian FOP Group 3 (KVED `62.01`/`62.02`/`72.19`) for SWIFT/SEPA/Wise/Deel + **Polar.sh / Paddle** (Merchant of Record) for card payments & commercial licenses.
- Tax forms: **W-8BEN** for US clients (0% withholding), *VAT Reverse Charge* note for EU invoices.
- Contracts: Free **Common Paper** Mutual NDA + PSA with Background IP Carve-out, Liability Cap, and OFAC/EU sanctions screening.
- Async-First CTO reply template:
  > "Happy to take a look. To skip the 30-min intro dance, send 3 lines: (1) your agent/model stack, (2) main bottleneck (token burn, PII airlock, or patch verification), (3) whether you want the 5-day Paid Teardown ($2.5k–$4.5k) or a 2–3 week Hardening Sprint ($8k–$15k). If there's a fit, we'll do a focused 15-min tech call."
