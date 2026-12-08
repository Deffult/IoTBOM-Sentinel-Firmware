# SafeIoT submission checklist

**Verify every item against the organizers' current official rules.** The only public SafeIoT information found while preparing this release came from third-party material describing a *Track 2: IoT SBOM, CBOM and AI-BOM verification* track, an official slide template, an ACM two-column paper, a pitch video and a pipeline repository layout. Treat all of that as unconfirmed until read on the official page.

## Ready in the repository
- [x] Offline tool covering SBOM, CBOM and AI-BOM verification (0.4.0)
- [x] Tests (43), evaluation script, CI workflow, SARIF output
- [x] README, architecture, threat model, roadmap, demo script, feature-matrix template
- [x] MIT license, `CITATION.cff`, `SECURITY.md`
- [x] Paper source (`paper/paper-acm.tex`, ACM sigconf) regenerated from the latest numbers (`make paper`); the PDF here is a generic two-column preview because the ACM class was not installed - compile on a machine with `acmart`
- [x] Claims audited: no accuracy, novelty, CVE-detection or compliance claim

## You must do (cannot be done from here)
- [ ] Read the official rules: eligible track, deliverables, page limit, team size, prize/payment terms for your country
- [ ] Fill author names, affiliation and e-mail in `paper/paper.template.md`, `CITATION.cff`, `LICENSE` holder; run `make paper`
- [ ] Re-flow the paper into the organizers' official ACM template if it differs from `sigconf`
- [ ] Create the **public** repository; check the MIT license, README and CI badge; tag `v0.4.0`; optionally mint a Zenodo DOI and update `CITATION.cff`
- [ ] Record the demo from the real build using `docs/demo-script.md`; use the official slide template if required
- [ ] Run the tests on a clean machine and note the Python version
- [ ] If the pipeline repository layout is mandatory, adapt the entry point (`iotbom-sentinel` command / `src/iotbom_sentinel.py`)
- [ ] Have one other person review the paper and reproduce the quick start
- [ ] Verify all links (repository, paper, video, release) while logged out
- [ ] Optional but valuable: add a real-corpus experiment and a baseline comparison (see roadmap)
