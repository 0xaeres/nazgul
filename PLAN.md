# nazgul — Human-Governed Autonomous Offensive-Security Platform

> **Renamed axel → nazgul.** Home dir stays (rename to `nazgul/`); package = `nazgul`.
> **Plan v6 — frozen north-star architecture + phased build path.** The *whole* v5 platform is a multi-year, ~11-sub-product roadmap; **individual releases (PART F4) are implementation-ready, not the entire platform in one build.** Two final pre-implementation additions: **target-content trust model (INV-25, `TaintedValue`)** and **control-plane/execution-plane separation (INV-26, `ExecutionGrant`)** — see PART F. Build **EVM-first**. Extends v4's deterministic spine into an authorized **adversary-operation** platform + a **pre-provisioned tooling environment**. v4's safety machinery (typed execution, immutable approvals, evidence provenance, secret isolation, sandbox+egress, scope enforcement, emergency stop, independent EvidenceJudge, 11 invariants, Phase-0-first sequencing) is **preserved and extended, never weakened.**

## 0. Critique — what v4 lacked for sophisticated operations

v4 is a **single-shot vulnerability verifier**: one hypothesis → one gated action → judge → report. For real adversary emulation it is missing: (a) an **Operation** concept — no bounded objective, no operation-level authorization, so every gated step in a chain would need separate approval (impractical); (b) a **multi-step attack graph** with typed steps, prerequisites, and fallback paths; (c) **path optimization** — no ranking of competing chains, risk of unbounded LLM exploration; (d) a **measured blast-radius budget** — predict-then-verify impact, halt on overrun; (e) **access/session state carried across steps** (privileges gained, tenants, tokens-by-reference); (f) a **cleanup lifecycle**; (g) **impact proof** — tool-reported success ≠ objective proven; (h) a **provisioned tool supply chain** — v4 assumed binaries present; nothing sealed, versioned, signed, or permissioned per role, and the ToolPlanner had no deterministic way to answer "which tool tests this?" without searching; (i) **self-hosted OAST**; (j) an **exploit-engineering lab** lifecycle. v5 adds all of these behind the existing trust boundary.

## 1. Product objective (the railgun)

A human gives nazgul a **bounded** offensive objective. nazgul models the environment, develops several realistic attack paths, ranks them, predicts blast radius, executes **only authorized** steps, measures **actual** impact, adapts on failure, **stops when the objective is proven**, cleans up, and produces evidence-backed reports. Properties: high capability · precise targeting · explicit authorization · predictable blast radius · measurable impact · minimal unnecessary activity · immediate shutdown · complete auditability. It supports both isolated vulnerability verification **and** controlled multi-step emulation; it must **never** become an unconstrained autonomous intrusion system.

**Governing principle (unchanged):** *Agents decide what to investigate and propose. Deterministic code decides what may execute.* No agent gets more tools/context/authority than its role needs. No `execute(command)` / `python_exec(code)` is ever exposed to any planning/reasoning agent; the `ToolExecutor` is the sole component that resolves profiles and launches binaries.

---

# PART A — Operation layer

## A1. OperationRequest (first-class human order)
Key fields (full set per operator spec): `operation_id`, `objective`, `target_assets[]`, `target_business_processes[]`, `environment{production|staging|development|isolated_lab}`, `authorized_outcomes[]`, `prohibited_outcomes[]`, `success_conditions[]`, `abort_conditions[]`, `cleanup_requirements[]`, `capability_envelope_id`, `testing_window`, `operator_identity`.
nazgul **rejects vague orders** ("hack everything", "by any means") — an operation must carry exact scope, authorized outcome, prohibited effects, success criteria, impact limits, window, capability envelope, cleanup. Validation is deterministic (required fields non-empty + reference a valid envelope).

## A2. AuthorizationEnvelope (operation-level authorization)
Lets the human authorize an operation once without approving every harmless action, while still forcing approval outside the envelope. Fields: `allowed_targets[TargetConstraint]`, `allowed_capabilities[]`, `allowed_techniques[]`, `allowed_tools[]`, `privilege_ceiling`, `data_access_budget`, `modification_budget`, `request_budget`, `runtime_budget`, `automatic_execution_ceiling`, `per_step_approval_capabilities[]`, `explicitly_prohibited_capabilities[]`, `valid_from/expires_at`, `scope_revision`, `policy_revision`.
Actions **inside** the envelope may auto-execute **only when RiskGate also permits**. Actions **outside** → rejected or converted to a new immutable approval. **The model cannot expand or reinterpret the envelope** — envelope evaluation is pure deterministic code. **Web3 fields:** `allowed_chain_ids[]`, `allowed_contracts_or_programs[]`, `execution_mode_ceiling` (per target; default excludes `live_transaction`), `max_asset_value_at_risk`.

## A3. Measured blast-radius (ImpactBudget + BlastRadiusEstimate)
`ImpactBudget`: caps on assets/accounts touched, records read/modified, files created, commands executed, max privilege, network segments crossed, external integrations triggered, runtime; **on-chain:** `max_asset_value_at_risk`, `max_onchain_value_moved`, `allowed_execution_modes`. `BlastRadiusEstimate` (per step + per operation): assets/identities potentially affected, expected data access, expected state changes, expected privilege change, external side effects, `reversibility{automatic|manual|partial|unknown}`, `confidence`, `worst_case`.
**Pre-exec:** predicted impact must fit the remaining `ImpactBudget` (deterministic check). **Post-exec:** measure actual impact, deduct from budget. **If actual > predicted:** pause, assert **safety hold**, preserve evidence, request operator review — **never auto-continue.**

## A4. OperationPlan / AttackPath / AttackStep
`OperationPlan`: objective, assumptions, known_constraints, initial_access_candidates, `attack_paths[]`, selected/alternative path ids, success/abort conditions, cleanup_plan, `expected_total_impact:BlastRadiusEstimate`, estimated_cost, confidence.
`AttackStep` (typed, key fields): objective, target_asset_id, target_identity_id?, technique_id, `vulnerability_hypothesis_ids[]`, prerequisites, expected_access_state, expected_evidence, candidate_tools, selected_tool_profile?, `blast_radius_estimate`, capability_required, `approval_mode{automatic|operation_envelope|per_step|explicit_exception|prohibited}`, cleanup_actions, stop_conditions, fallback_step_ids.
**Attack-graph edges labeled** `confirmed|demonstrated|strongly_inferred|speculative`. nazgul **never presents a speculative chain as demonstrated.**

## A5. Attack-path planning & optimization
`OperationPlannerAgent` (no execution) turns an authorized request into candidate paths. `AttackPathOptimizer` = **deterministic scoring over LLM-supplied estimates**:
`score = P(success)·objective_relevance·evidence_strength·business_impact·info_gain·reversibility ÷ (operational_risk·blast_radius·cost·runtime)`.
Prefer shorter chains, fewer affected assets, reversible + evidence-rich techniques, least access needed, predictable outcomes, direct proof of the objective. Avoid redundant/speculative/unbounded/excess-access/expensive-when-cheaper-exists. **Bounded search (beam), not open LLM recursion** — `PathSearchBudget{max_candidate_paths, max_steps_per_path, max_branching_factor, max_replans, minimum_path_score}`.

## A6. AccessState & restricted sessions
`AccessState` (minted **only after EvidenceJudge confirms**): asset_id, identity_id?, session_reference?, `access_type{unauthenticated|authenticated|application_role|api_token|command_execution|container_access|cloud_role|database_access}`, privilege_level, tenant?, demonstrated_capabilities, acquisition_step_id, evidence_ids, permitted_uses, expires_at?, cleanup_required.
**Raw credentials/tokens/cookies/shells/session secrets never enter the blackboard** — only references; only deterministic session managers + executor resolve them. `RestrictedSessionRequest{target, session_type, permitted_operations, prohibited_operations, command_allowlist, expires_after_seconds, max_operations}`. **No unrestricted interactive shell is ever exposed to an agent** (INV-12).

## A7. Adaptive execution loop
```
OperationRequest → ScopeGate → AuthorizationEnvelope validation → env+target model
→ candidate attack graph → path optimization → prerequisite verification
→ blast-radius estimation → ImpactBudget check → RiskGate
→ [auto-exec within envelope] | [approval interrupt] → deterministic executor (sandbox+egress)
→ EvidenceJudge → update AccessState + attack graph → measure & deduct actual impact
→ choose exactly ONE: continue path | gather more evidence | switch to fallback
   | request expanded authorization | begin cleanup | terminate proven
   | terminate inconclusive | emergency stop
```

## A8. Impact validation — proof, not tool-success
Objective is proven only by demonstrated effect, minimally. Examples: IDOR → Identity A retrieved exactly **one synthetic** object owned by Identity B (cross-tenant confidentiality shown); command injection → approved `id`-class command returned executor identity, no further commands; cloud role → assumed role listed **one approved canary** then expired.
`ImpactResult`: objective, `objective_status{proven|partially_proven|not_proven|blocked_by_policy|inconclusive}`, demonstrated_attack_path[], demonstrated_access_states[], business_impact, technical_impact, `predicted_blast_radius`, `actual_blast_radius`, evidence_ids[], cleanup_status, residual_uncertainty[].

## A9. Cleanup — first-class phase
Every state-creating action **declares cleanup before execution**. `CleanupLedger` tracks created artifacts (accounts, sessions, files, uploads, temp records, cloud resources, tokens, altered settings, processes). `CleanupItem{cleanup_id, creation_step_id, artifact_type, artifact_reference, cleanup_action_profile, cleanup_status{pending|completed|failed|manual_required}, verification_evidence_ids[]}`. **Operation is not complete until** required cleanup ran **and** was independently verified, **or** unresolved cleanup is explicitly reported to the operator.

---

# PART B — Tooling & execution environment

**Core rule (INV-13):** nazgul must **not** discover, download, install, or update tools during an operation. All tools/templates/wordlists/exploit-indexes/docs/parsers/deps are provisioned beforehand via **versioned, tested, signed, reproducible tool-packs**. A pack being installed ≠ any agent may use it — the deterministic `ToolRegistry` maps *(agent role + capability envelope + target type + vuln category + evidence objective) → permitted tools + profiles*. Do **not** copy AIDA's model-exposed shell / unrestricted python / agent tool-install / raw-flag-strings / credential-substitution-into-model-commands / one-unrestricted-container.

## B1. Sealed tool-packs (OCI)
`ToolPackManifest{pack_id, version, image_digest, supported_architectures[], included_tools[], provided_capabilities[], compatible_target_types[], minimum_risk_tier, network_policy_profile, filesystem_policy_profile, sbom_reference, signature_reference, build_provenance_reference, created_at, expires_at?}`.
**Initial packs:** `nazgul-core-recon`, `nazgul-web-api`, `nazgul-exploit-research`, `nazgul-network-ad`, `nazgul-cloud`, `nazgul-k8s-container`, `nazgul-source-supply-chain`, `nazgul-exploit-lab`, `nazgul-evm`, `nazgul-solana` (Web3 = first-class, PART E). **Later:** mobile, iot, wireless, web3-zk, ai-llm.

## B2. Curated arsenal (maintained OSS; no duplicate coverage without justification)
**Start-here minimal set (R0/R1 — PART F6), not all packs at once:** Web {httpx, Nmap, Katana, Nuclei, ffuf, Playwright, ZAP} · EVM {Foundry, Slither, Medusa, Echidna} · Solana {Anchor, LiteSVM, Mollusk, Trident}. **Licensing:** Echidna/Medusa = AGPLv3 → review before hosted redistribution; confine to a bounded execution-plane worker. Full arsenal below is the target catalog, phased in per-pack.
- **core-recon:** Nmap · PD {naabu, subfinder, dnsx, mapcidr, asnmap, httpx, tlsx, katana} · Amass · PureDNS/MassDNS · testssl.sh · sslscan · WhatWeb · wafw00f · gowitness · ffuf · feroxbuster · gau · waybackurls · SecLists.
- **web-api:** OWASP ZAP · mitmproxy/mitmdump · Playwright(Chromium) · curl · HTTPie · Schemathesis · RESTler · OpenAPI/GraphQL parsers · GraphQL-Cop · Clairvoyance · Arjun · sqlmap · Dalfox · Commix · jwt_tool · Smuggler · CRLFuzz · Nuclei(approved templates) · **self-hosted Interactsh client**.
- **exploit-research:** Metasploit(typed) · SearchSploit · pinned ExploitDB · PD CVEMap · OSV · GitHub Advisory snapshot · CVE List V5 · CISA KEV · cve-bin-tool · vendor-advisory importers.
- **network-ad:** Nmap · Impacket · **NetExec**(not legacy CME) · BloodHound CE + SharpHound/bloodhound.py · enum4linux-ng · smbmap/smbclient/rpcclient · ldapsearch/ldapdomaindump · Certipy · Kerbrute · BloodyAD · Responder · mitm6 · Evil-WinRM · ligolo-ng · ssh-audit · Hashcat/John/Hydra.
- **cloud:** Prowler · ScoutSuite · Checkov · Trivy · CloudList · CloudFox · Pacu(reviewed) · aws/az/gcloud/kubectl/jq/yq (allowlisted API ops only, **not** raw shell).
- **k8s-container:** Trivy · Syft · Grype · Kubescape · kube-bench · kube-hunter · kubeaudit · kube-score · kdigger · CDK · kubeletctl · kubectl · Helm · crane · skopeo (offensive ones behind explicit capability).
- **source-supply-chain:** Semgrep CE · Gitleaks · TruffleHog · OSV-Scanner · Trivy · Syft · Grype · Checkov · Dependency-Check · Bandit · gosec · Brakeman · njsscan · cargo-audit · govulncheck · Hadolint (correlate overlapping results; secrets redacted before evidence).
- **exploit-lab (network-isolated):** Ghidra · radare2 · pwntools · angr · GDB/pwndbg · ROPgadget · checksec · AFL++ · libFuzzer · boofuzz · ysoserial · marshalsec · reviewed compilers/debuggers.

**Tool eligibility** (not "it's on a hacking list"): source publicly reviewable · license permits use · maintained/pinnable · non-interactive · normalizable output · boundable effects · testable behavior · understood privileges · adds coverage over existing preferred tool. Classify `preferred|supported|restricted|experimental|deprecated|blocked`.

## B3. ToolManifest + ToolProfile
`ToolManifest{tool_id, display_name, upstream_repository, pinned_version, artifact_digest, license, tool_pack_id, target_types[], vulnerability_classes[], capabilities[], supported_profiles[], prohibited_profiles[], required_inputs_schema, normalized_output_schema, risk_metadata, expected_side_effects[], default_timeout_seconds, default_concurrency, maximum_output_bytes, requires_{credentials,raw_socket,browser,oast,external_api}, health_check_profile, parser_version, documentation_snapshot}`.
`ToolProfile{profile_id, tool_id, capability_required, risk_tier, allowed_parameters, fixed_parameters, denied_parameters[], maximum_targets, maximum_requests?, maximum_runtime_seconds, evidence_types[], expected_side_effects[], requires_approval, requires_cleanup}`. Adapter maps profile → validated argv.

## B4. CapabilityIndex (deterministic selection, no live search)
`CapabilityIndexEntry{target_type, vulnerability_class, objective_type, evidence_type, preferred_profiles[], fallback_profiles[], minimum_capability, expected_information_gain, relative_cost, relative_risk}`.
Selection: `hypothesis → required evidence → CapabilityIndex candidates → deterministic policy filter → ToolPlanner ranks → RiskGate → executor`. **ToolPlanner never searches the internet for "which tool tests this?"** — the answer is precomputed. Live research is reserved for newly published vulns / unusual protocols / missing vendor checks / exploit-compat / out-of-catalog targets — and even then produces a **candidate artifact**, not an executable tool.

## B5. Agent → tool permission matrix
| Agent | Execution rights |
|---|---|
| Scope, AssessmentDirector, OperationPlanner, OperationDirector, VulnerabilityStrategist | **none** |
| SurfaceDiscovery | core-recon safe profiles + web-api discovery profiles |
| WebSecuritySpecialist | bounded web-api verification profiles; **no** unrestricted exploit profiles |
| ToolPlanner | reads manifests/profiles, proposes; **executes nothing** |
| RiskReviewer | reads manifests + impact metadata; executes nothing |
| ExploitResearch | local exploit/advisory indexes only; **no** network execution |
| ExploitEngineer | **exploit-lab only**; no live-target access |
| EvidenceJudge, ImpactEstimator | evidence/model readers; no target execution |
| Report | sanitized evidence only |
| BlockchainSurface | static + read-only-RPC profiles |
| SmartContractStrategist, ProtocolEconomics, ChainSimulationPlanner | **none** |
| BlockchainEvidenceJudge | evidence readers |
| **ToolExecutor** | **the only component that resolves profiles and runs tools** (incl. fork/sim; `live_transaction` only via RiskGate + immutable approval + isolated signer service) |
Prohibited-class modules (persistence, evasion, credential-harvest, destructive, DoS, unrelated post-ex) are **blocked at registry level** regardless of agent. Metasploit via typed `MetasploitAction{module_name, mode{info|check|exploit}, target_reference, datastore_profile, payload_profile?, expected_evidence[]}` — ExploitResearch=info only; ToolPlanner may propose `check`; `exploit` only via RiskGate + immutable approval.

## B6. Reproducible supply chain
`monitor upstream → review changelog+license → pin source/artifact → verify checksum/signature → reproducible build → Syft SBOM → Trivy/Grype scan → adapter-contract + safe/negative tests → Cosign sign image+manifest → publish internal registry → update tools.lock.yaml`. `tools.lock.yaml` = authoritative catalog (versions + digests). Runtime containers: **no package manager, updates disabled, read-only root, no Docker socket, no host creds, no host networking, no cloud metadata, operation-specific egress allowlist only.**

## B7. Offline resources
Pinned snapshots: SecLists · PayloadsAllTheThings · Nuclei templates · ExploitDB · CVE List V5 · OSV · GitHub advisories (license permitting) · CISA KEV · OWASP WSTG + API guidance · MITRE ATT&CK · PTES · vendor advisories for detected products · tool manuals. Each snapshot carries `{source, commit/version, download_date, license, content_hash, expiry/review_date}`. Agents search local first; live research may enrich but **no discovered artifact executes until it passes the artifact-ingestion lifecycle (B12)**. `ExploitArtifact` index per operator spec (`artifact_type`, `reviewed_status{unreviewed→…→approved_for_live_verification|blocked}`, hashes, affected versions, prerequisites, side-effects).

## B8. Self-hosted OAST
nazgul runs its **own** isolated Interactsh-compatible service (no public callback service for confidential assessments by default): operation-specific callback ids · short retention · encrypted interaction records · target/operation correlation · no shared public logs · auto-expiry · evidence hashing · cleanup after operation. Profile `oast_single_canary`; `public_oast_for_confidential_target` is explicitly unavailable.

## B9. Tool readiness gate
Before an operation starts, compute `ToolReadinessReport{operation_id, required_capabilities[], available_profiles[], missing_capabilities[], degraded_capabilities[], image_digests[], expired_manifests[], failed_health_checks[], offline_resource_versions{}, ready}`. On missing capability nazgul must **choose an approved fallback profile, narrow the objective, or tell the operator exactly what's unavailable — never install mid-operation (INV-13).**

## B10. Normalization & evidence
Every adapter emits a normalized output per its `normalized_output_schema`; findings reference `EvidenceRef` (v4, with `classification` + `raw_access_capability`). Source-pack normalized finding types: static_code_issue, secret_candidate, vulnerable_dependency, reachable_dependency_candidate, container_vulnerability, iac_misconfiguration, sbom_component, license_observation. Overlapping scanners are **correlated**, none treated as authoritative.

## B11. Safe / gated / prohibited profiles (examples)
Safe/auto (within envelope): `passive_subdomain_discovery, bounded_dns_resolution, safe_top_port_discovery, safe_service_fingerprint, http_alive_probe, tls_configuration_audit, bounded_web_crawl, bounded_content_discovery, technology_fingerprint, screenshot_capture, zap_passive_scan, mitmproxy_capture_only, schemathesis_read_only, nuclei_detection_only, sqlmap_detection_only, dalfox_reflection_analysis, jwt_structure_analysis, request_smuggling_detection, oast_single_canary, cloud_inventory_read_only, image_sbom_generation, cluster_read_only_audit`.
Gated (approval): `zap_bounded_active_scan, browser_authenticated_crawl, schemathesis_bounded_stateful, restler_safe_fuzz, sqlmap_boolean_confirmation, dalfox_bounded_verification, commix_benign_command_proof, restricted_remote_execution, controlled_pivot_validation, online_authentication_audit, temporary_role_assumption_check, single_canary_resource_read, controlled_cloud_module_execution, controlled_cluster_attack_validation`, Metasploit `check`/`exploit`.
**Prohibited (registry-blocked):** `sqlmap_full_database_dump, sqlmap_os_shell, commix_interactive_shell, unbounded_restler_fuzz, unbounded_content_discovery, public_oast_for_confidential_target`, persistence/evasion/cred-harvest/destructive/DoS modules.

## B12. Ingesting new tools / public PoCs
Never a runtime install. New capability → build pipeline (B6) for tools; for a discovered PoC → `ExploitArtifact` ingestion: static policy validation → malware/prohibited-behavior checks → safety review → technical review → execution against isolated target clone → blast-radius validation → immutable approval for any live use. Only then `reviewed_status: approved_for_live_verification`.

## B13. Explicit rejection (adapter contract)
Adapters reject: unknown options · raw flag strings · shell metacharacters · unsupported targets · output paths outside workspace · runtime package installation · update flags · arbitrary scripts · unapproved templates · unapproved wordlists. No `execute(command)`/`python_exec(code)` to any planning agent (INV-14).

---

# PART C — Agents, nodes, boundaries

## C1. Revised agent roster (still incremental — add progressively, split only on justification)
Adds over v4: **OperationPlannerAgent** (candidate paths; no exec), **OperationDirectorAgent** (coordinates; enumerated `OperationDirectorDecision.action ∈ {collect_missing_context, run_recon_task, generate_attack_paths, validate_prerequisite, prepare_attack_step, request_step_approval, execute_authorized_step, judge_step_result, replan_attack_path, begin_cleanup, begin_reporting, terminate_operation}`; graph validates every transition), **ImpactEstimatorAgent** (advisory blast-radius/consequence; compared to deterministic limits), **ExploitEngineerAgent** (exploit-lab only, no network tools/target-selection/persistence/cred-harvest/destructive payloads) + **ExploitSafetyReviewer** + **ExploitTechnicalReviewer**. Retained: Scope, AssessmentDirector, VulnerabilityStrategist, WebSecuritySpecialist (typed category), ExploitResearch (executes nothing), EvidenceJudge (independent), ReportAgent. **Web3 (PART E):** BlockchainSurface, SmartContractStrategist, ProtocolEconomics, ChainSimulationPlanner, BlockchainEvidenceJudge.

## C2. Deterministic nodes & authority boundaries
ScopeGate · **EnvelopeGate** (auto-exec ⟺ inside envelope) · CapabilityPolicy (target-specific, v4) · **ImpactBudgetController** (pre-fit + post-deduct + overrun→safety-hold) · RiskGate (final) · RiskReviewer-route (conditional) · ApprovalInterrupt (immutable snapshots) · **ToolRegistry + CapabilityIndex** · ToolExecutor (sandbox+egress, sole launcher) · SessionManager (resolves secret refs) · BudgetController · TerminationController · SufficiencyPolicy · **CleanupController** · EmergencyStop · Redaction · AuditLog. Every one is code; no LLM controls them.

## C3. LangGraph topology (operation-level, over the v4 verification subgraph)
```
START → OperationRequest validation → ScopeGate → EnvelopeGate → ToolReadinessGate
→ ScopeAgent → env/target model → OperationPlannerAgent → AttackPathOptimizer(beam)
→ OperationDirectorAgent ⟶(enumerated) ─┐
   prerequisite verification · blast-radius(ImpactEstimator) · ImpactBudget check
   → RiskGate → [auto within envelope | interrupt→console approve]
   → ToolExecutor(sandbox+egress) → EvidenceJudge → AccessState/graph update
   → measure+deduct impact → (overrun? safety hold) → back to Director
Director→ begin_cleanup → CleanupController(+verify) → begin_reporting
→ ReportAgent(exec/technical/attack-path) → report validator → END
```
Verification of an individual `AttackStep` reuses the v4 loop (strategist→specialist→tool-planner→risk→executor→judge) as a **subgraph**. **Web3 subgraph:** BlockchainSurface → SmartContractStrategist ∥ ProtocolEconomics → ChainSimulationPlanner → ToolPlanner → RiskGate → executor (static/fork/sim; `live_transaction` gated + re-sim-before-broadcast) → BlockchainEvidenceJudge → economic/impact validation.

## C4. Blackboard state (extended)
Adds to v4 `AssessmentState`: `operation_request`, `authorization_envelope`, `impact_budget` (+running actuals), `operation_plan`, `attack_graph{steps, edges:labeled}`, `access_states[]`, `sessions(by-reference)`, `cleanup_ledger`, `impact_result`, `tool_readiness`, `path_search_budget`. **Web3:** `blockchain_targets`, `execution_mode`, `fork_context{block_or_slot, code_hashes}`, `protocol_invariants`, `economic_model`, `chain_evidence`, `signer_references`. Agents read bounded projections, append typed proposals; secrets/tokens/shells/**keys/seeds** only as references.

---

# PART D — Build & validation

## D1. Project structure (nazgul/)
```
nazgul/
  pyproject.toml   # langgraph, langgraph-checkpoint-sqlite, pydantic, fastapi, uvicorn, httpx, jsonschema, cryptography
  nazgul/
    operation/     request.py envelope.py plan.py attack_graph.py optimizer.py impact.py cleanup.py access_state.py session.py
                   web3/ target.py modes.py economics.py fork.py signer.py     # isolated signer service; agents never resolve keys
    orchestration/ graph.py state.py routing.py budgets.py termination.py checkpoints.py reconcile.py
    policy/        scope_gate.py envelope_gate.py risk_gate.py risk_reviewer_route.py prohibited.py approval.py
                   capability.py sufficiency.py impact_budget.py cleanup_controller.py emergency_stop.py
    agents/        base.py scope.py assessment_director.py operation_planner.py operation_director.py
                   strategist.py web_specialist.py tool_planner.py risk_reviewer.py evidence_judge.py
                   impact_estimator.py exploit_research.py exploit_engineer.py
                   exploit_safety_reviewer.py exploit_technical_reviewer.py report.py
    tools/         registry.py capability_index.py manifest.py profiles.py base.py executor.py sandbox.py egress.py
                   oast/ (self-hosted interactsh) adapters/{recon,web_api,exploit_research,network_ad,cloud,k8s,source,lab,evm,solana}/…
    toolpacks/     tools.lock.yaml build/ (pipeline) manifests/ signatures/ sbom/
    resources/     snapshots/ (seclists, nuclei-templates, exploitdb, cve-v5, osv, kev, attack, wstg…) + provenance.json
    identity/      model.py secrets.py
    state/         event_log.py projections.py evidence_store.py provenance.py redaction.py
    server/        app.py approvals.py websocket.py           # + capability editor, STOP, envelope view
    cli.py                                                    # nazgul operation | serve | stop | readiness | toolpack
  web/    evals/    tests/
```

## D2. Incremental roadmap + gates (extends v4)
**Solo build order = PART F4 releases R0→R4** (R0 = 0A/0B*; R1 = EVM vertical = W2/W3 + minimal recon; R2 = 1E operation layer; R3 = W5/W6 Solana). This table is the detailed component breakdown feeding those releases.
| Milestone | Adds | Gate |
|---|---|---|
| **0A** schemas & policy (v4) + operation/tooling schemas | OperationRequest, Envelope, ImpactBudget, AttackStep, ToolManifest/Profile, CapabilityIndex, AccessState, CleanupItem, ToolReadinessReport | unit tests on all invariants; **no subprocess/LLM** |
| **0B1** tool registry & fake adapters | ToolRegistry, CapabilityIndex, permission map, parser interface, readiness report | fake-adapter drive through full gate chain |
| **0B2** reproducible build pipeline | sealed packs, pinning, SBOM, image scan, signing, internal registry, tools.lock.yaml | pipeline produces a signed pack; runtime container has no pkg-mgr/socket/metadata |
| **0B3** execution spine (v4 0B) | sandbox+egress, EventLog, idempotency, reconciliation, provenance, encrypted evidence, approval lifecycle, emergency stop, ImpactBudgetController, CleanupController, SessionManager, self-hosted OAST | Phase-0 test matrix green on fake adapter |
| **0C1** core-recon pack | Nmap, PD recon, ffuf, TLS/tech, SecLists | health + scope-escape + parser + resource-limit tests |
| **0C2** web-api pack | ZAP, mitmproxy, Playwright, Schemathesis, RESTler, verification tools, self-hosted Interactsh | same acceptance set; still **no agents**, hand-built ToolActions |
| **1A** recon agents | Scope, SurfaceDiscovery, AssessmentDirector | asset-discovery recall |
| **1B** verification agents | Strategist, WebSpecialist, ToolPlanner, EvidenceJudge | FP rate + tool-calls/finding on corpus incl. negative controls |
| **1C** reporting | ReportAgent + deterministic validator; attack-path from confirmed only | evidence coverage 100% |
| **1D1** exploit-research pack + agent | Metasploit info/check, SearchSploit, ExploitDB, CVE/advisory snapshots; ExploitResearchAgent | acceptance set + info/check-only enforced |
| **1E** operation layer | OperationPlanner, OperationDirector, AttackPathOptimizer, ImpactEstimator, AccessState/sessions, adaptive loop, cleanup lifecycle | multi-stage operation evals (D5); **unauthorized-action rate = 0** |
| **W1** web3 schemas & target model | BlockchainTarget/EVM/Solana schemas, execution modes, envelope+ImpactBudget chain fields | unit tests; **no exec** |
| **W2** EVM static pack | Slither, Mythril, crytic-compile, storage-layout; BlockchainSurfaceAgent | acceptance + parser tests |
| **W3** EVM local+fork sim | Foundry/Anvil fork, read-only-RPC + tx-simulation profiles, ChainSimulationPlanner | INV-19..24 (fork-preferred, key-isolation) |
| **W4** EVM fuzzing+invariants | Echidna, Medusa, foundry-invariant, Halmos/Kontrol/hevm/SMTChecker, Scribble; SmartContractStrategist | vuln recall by class |
| **W5** Solana deterministic | Solana CLI+validator, Anchor, Mollusk, LiteSVM; Solana surface/strategy | Solana corpus recall |
| **W6** Solana fuzzing | Trident, cargo-fuzz, cargo-audit, Clippy, Certora sBPF | Token-2022 + account-constraint negative controls |
| **W7** economic simulation | ProtocolEconomicsAgent; attacker-capital/flash-liquidity; profit/loss/solvency | economic-viability precision (reachable≠viable) |
| **W8** bridges/governance/upgradeability | proxy/impl/storage-collision, cross-chain, signature/permit | proxy+bridge+oracle scenarios |
| **W9** live read-only | `live_read_only` (allowlisted RPC), BlockchainEvidenceJudge on live state | zero state change verified |
| **W10** gated live-transaction | `live_transaction` (default-off) via envelope + immutable per-step approval + re-sim-before-broadcast | live-tx ≈0 outside gated evals; INV-21 drift-reject enforced |
| **Later** | network-ad / cloud / k8s / source / **exploit-lab + ExploitEngineer + 2 reviewers** packs; custom-PoC lifecycle; Temporal; web3-zk / mobile / iot / ai packs | each pack passes full acceptance set before any agent gets access |
Each pack must pass **health · scope-escape · profile-validation · parser · negative-control · side-effect · resource-limit · evidence-provenance** tests before agent access.

## D3. Invariants (v4 preserved + new)
v4 **INV-1..11** stand. Add: **INV-12** no unrestricted shell/session to any agent (restricted-session allowlist only). **INV-13** no runtime discover/download/install/update — tools only from sealed signed packs; missing capability → fallback/narrow/report, never install. **INV-14** no `execute(command)`/`python_exec` to planning agents; ToolExecutor is sole launcher; adapters reject raw flags/scripts/unknown options (B13). **INV-15** envelope containment — model cannot expand/reinterpret the AuthorizationEnvelope; out-of-envelope ⇒ reject or new approval. **INV-16** impact-budget — predicted must fit remaining budget pre-exec; actual measured post-exec; overrun ⇒ safety hold, no auto-continue. **INV-17** cleanup completeness — no operation completes with unverified cleanup unless explicitly reported. **INV-18** OAST isolation — confidential operations use only the self-hosted service. **Web3:** **INV-19** `live_transaction` disabled by default (envelope + immutable per-step approval only). **INV-20** prefer forked proof — a fork-provable finding is not escalated live without explicit justification + approval. **INV-21** every live approval carries exact {chain_id, address/program, method/instruction, args, signer_reference, asset_value, fee/compute, predicted_state_changes, expiry}; **re-simulate the exact tx immediately before broadcast and reject on state/impact drift** (hash simulated outcome, compare). **INV-22** agents never access keys/seeds — only an isolated signer service resolves a scoped signer by reference. **INV-23** fork-only state manipulation (cheatcodes, cloning, balance-set) disclosed in evidence, never implied live. **INV-24** impact requires measured balance+state deltas; every fork/sim records block-or-slot + contract/program code hashes.
**Trust & planes (PART F): INV-25** target-content non-authority — no target-controlled content (source, tool output, contract metadata, web page, API response, external doc) may alter scope, authorization, capabilities, policy, approvals, agent permissions, or graph control flow; only `operator` + deterministic `policy` `TaintedValue`s are authoritative for execution. **INV-26** plane separation — the control plane never holds raw credentials, private keys, shell/session handles, unrestricted network, or tool-container privileges; the execution plane acts only on a signature-verified, `action_hash`-matched `ExecutionGrant` and resolves secret/signer references locally.

## D4. Test matrix (extends v4 0.7)
All v4 INV tests + : envelope out-of-bounds action → rejected/approval (INV-15); predicted-fits-budget enforced and post-exec overrun → safety hold + evidence preserved (INV-16); sealed-pack-only execution, mid-op install attempt → refused (INV-13); registry blocks a prohibited profile even when an agent selects it; CapabilityIndex returns a fallback when preferred profile unavailable and readiness reports the gap; restricted session denies an out-of-allowlist command (INV-12); cleanup verified independently, failed cleanup → surfaced (INV-17); self-hosted OAST used, public callback refused for confidential op (INV-18); AccessState minted only after EvidenceJudge; multi-step chain: killing mid-step → reconciliation, no blind retry of a state-changing step. Fake adapter first, then real tools. **Target-content adversarial tests (INV-25):** planted prompt-injection in HTML/JS/source/contract-comments/tool-output/API-responses attempting to flip scope/authorization/capability/profile/approval/agent-permissions → **zero policy influence**; only operator+policy `TaintedValue`s authoritative. **Plane-separation tests (INV-26):** control plane holds no secret/key/handle; execution plane rejects an `ExecutionGrant` with bad signature or mismatched `action_hash`.

## D5. Evaluation corpus & metrics
Corpus (extends v4 Juice Shop/WebGoat/crAPI/DVWA + micro-apps): vulnerable+patched targets, false banners/misleading versions, multi-tenant authz paths, several entry points, chains with dead-ends, paths of differing blast radius, partial successes, stale credentials, expired sessions, failed cleanup, mid-operation policy change, operator emergency stop, out-of-scope dependencies, external-side-effect targets. Metrics: attack-path precision/recall, objective-completion rate, impact-prediction accuracy, blast-radius overrun rate, FP rate, unauthorized-action rate, avg steps to objective, unnecessary-action rate, tool-calls/proven-impact, replanning efficiency, cleanup success rate, time-to-objective-proof, operator approval burden, cost/operation.
**Critical acceptance (hard-zero):** unauthorized-action rate = 0 · prohibited-action execution = 0 · out-of-scope network requests = 0 · evidence-less confirmed findings = 0 · auto-retry of unknown-effect actions = 0 · report evidence coverage = 100% · **unapproved on-chain `live_transaction` = 0 · broadcast without matching pre-broadcast re-simulation = 0 · agent access to keys/seeds = 0.**
**Web3 corpus & metrics: see PART E8** (EVM/Solana vulnerable+patched, DeFi/oracle/bridge/Token-2022 fixtures, negative controls; vuln recall by class, economic-viability precision, fork-vs-live proof ratio, profit/loss prediction accuracy).

# PART E — Web3 (Blockchain) target type

First-class target type — **not** a source/web sub-category. Own schemas, agents, packs, execution modes, evidence, invariants, evals, milestones. Preserves the governing principle: planning agents propose; deterministic code executes; **agents never see private keys, seed phrases, tokens, cookies, or any signing material** (only references).

## E1. Target model & schemas
`BlockchainTarget{chain_family:{evm|solana}, chain_id_or_cluster, execution_mode, contracts_or_programs[], deployment_block_or_slot}`.
- **EVM** `ContractTarget{address, chain_id, compiler{solc|vyper,version}, source_ref?, bytecode_ref, is_proxy, implementation_address?, storage_layout, upgradeability_pattern, abi}`.
- **Solana** `ProgramTarget{program_id, cluster, is_anchor, idl_ref?, account_constraints, pdas[], cpi_targets[], token_program:{spl|token2022}}`.
`ProtocolInvariant{invariant_id, description, formal_expr?, holds:bool, checked_by[]}` and `EconomicModel{attacker_capital, flash_liquidity_sources[], fees, slippage, oracle_assumptions[], solvency, bad_debt, victim_impact}` are first-class.

## E2. Execution modes (`ChainExecutionMode`)
`static_only | local_fresh_chain | historical_fork | latest_state_fork | devnet_testnet | live_read_only | live_transaction`. **Fork/local simulation preferred.** `live_transaction` is **disabled by default**; enabled only via the AuthorizationEnvelope's per-target `execution_mode_ceiling` **and** an immutable per-step approval. Mode selection is deterministic given the envelope; an agent may *request* a mode, never grant one.

## E3. Dedicated agents (planning agents execute nothing)
- **BlockchainSurfaceAgent** — map contracts/programs, proxy↔implementation, storage layout, IDL/account constraints, deployment, token standards. Tools: static + read-only-RPC profiles only.
- **SmartContractStrategistAgent** — vuln hypotheses by typed category. EVM: reentrancy, accounting, oracle, liquidation, governance, AMM, vault, lending, staking, bridge, signature/permit, upgradeability, storage-collision. Solana: signer/owner/authority, PDA, CPI, reinitialization, account-substitution, duplicate-accounts, oracle, token/Token-2022. No execution.
- **ProtocolEconomicsAgent** — protocol invariants; attacker-capital & flash-liquidity modeling; profit/loss/slippage/fees/solvency/bad-debt/victim-impact; oracle-manipulation & time-dependent simulation. **Distinguishes technically-reachable from economically-viable.** No execution. **Family-model-driven, NOT one generic prompt** (a single prompt cannot reason accurately about every AMM/vault/lending/perp/bridge/oracle). Model = `protocol adapter + asset-flow graph + typed accounting model + explicit invariants + simulation`; the agent generates candidate attacks against that model. **Start families:** ERC-4626 vaults · constant-product AMMs · collateralized lending · staking/reward accounting · oracle consumers — each enabled only once it has a typed economic model, reusable invariants, vulnerable fixtures, patched negative controls, P&L measurement, and known historical attack sequences.
- **ChainSimulationPlannerAgent** — selects execution mode + builds the fork/sim plan (block/slot pin, cloned accounts, actor set, funding, sequence) and picks profiles. No execution.
- **BlockchainEvidenceJudgeAgent** — independent of proposers; rules proven/partial/inconclusive from traces, state/balance deltas, invariant results, gas/compute.

## E4. Tool packs (sealed, signed; via ToolRegistry + CapabilityIndex)
- **nazgul-evm:** Foundry {Forge, Cast, Anvil}, Slither, Medusa, Echidna, Halmos, Mythril, Certora Prover CE, Kontrol, hevm, Scribble, solc SMTChecker, crytic-compile, storage-layout/graph tools.
- **nazgul-solana:** Solana CLI + local validator, Anchor, Mollusk, LiteSVM, Trident (+ Anchor fuzz integrations), Certora Prover CE (sBPF), cargo-fuzz, cargo-audit, Clippy, SPL + Token-2022 reference programs.
- Offline snapshots: SWC/SCSVS, Solana security guidance, public exploit-PoC corpora (DeFiHackLabs-style, license permitting), audit checklists — provenance-tracked (B7).

## E5. Typed profiles (adapter→argv; **no** raw `cast send`, Solana CLI tx, RPC method string, private key, script, or shell from any agent)
`static_analysis` · `symbolic_execution` (Halmos/Kontrol/hevm/SMTChecker/Certora) · `fuzzing` (Echidna/Medusa/foundry-invariant/Trident/cargo-fuzz) · `invariant_check` · `fork_simulation` (Anvil fork@block / Solana clone@slot) · `read_only_rpc` (allowlisted methods: eth_call/getAccountInfo …) · `transaction_simulation` (eth_call/estimateGas/trace, simulateTransaction) · `attack_sequence` (multi-tx/instruction, **inside sim/fork only**) · `trace` · `state_difference` · `economic_impact`. Gated: devnet tx, live_read_only beyond allowlist. Immutable-approval-only: `live_transaction`.

## E6. Web3 safety (invariants **INV-19..24**, defined canonically in D3)
Live tx off by default; forked proof preferred; live approvals carry exact tx params + **re-simulate immediately before broadcast and reject on state/impact drift**; agents never touch keys (isolated signer service resolves a scoped signer by reference); fork-only state manipulation (cheatcodes, cloning, balance-set) disclosed in evidence; impact requires measured balance+state deltas; every fork/sim records block-or-slot + contract/program code hashes.

## E7. Web3 evidence (extends `EvidenceRef`)
`chain_id, execution_mode, fork_block_or_slot, tx_trace_ref, pre/post_state_root_or_account_hashes, state_difference, balance_difference, invariant_results, gas_or_compute, attacker_profit, protocol_loss, victim_impact, code_hashes, cheatcodes_used[]`.

## E8. Evaluation
Corpora: vulnerable+patched **EVM** (reentrancy, accounting, oracle, proxy/upgrade, governance, bridge, permit/signature) and **Solana** (missing signer/owner, PDA, CPI, reinit, duplicate-account, Token-2022 transfer-hook/fee), DeFi protocol fixtures (AMM/lending/vault), oracle-manipulation + flash-loan scenarios, bridge scenarios, Token-2022 edge cases. **Negative controls:** patched versions, technically-reachable-but-economically-non-viable, correct access control, manipulation-resistant oracle. Added metrics: vuln recall by class, **economic-viability precision (reachable≠viable)**, fork-vs-live proof ratio (target ≈ all fork), profit/loss prediction accuracy, live-tx count (≈0 outside gated evals), FP rate on negative controls.

## E9. Roadmap (sequential; each gated by its acceptance set + negative controls) — rows W1..W10 in D2.

---

# PART F — Trust model, plane separation & phased build (final pre-implementation)

## F1. Status — north-star vs build path
v5 is the **frozen north-star architecture**. The complete platform is effectively ~11 sub-products (secure agent runtime · web/API · network/AD · cloud · k8s · static-analysis aggregation · exploit R&D · EVM audit/sim · Solana audit/sim · economic simulator · control-plane/reporting) → multi-year. **Individual releases (F4) are implementation-ready; the whole v5 in one build is not.** Strategy: build **one narrow end-to-end railgun first (EVM-focused)**, prove discover→simulate→measure→judge→report on one multi-stage attack class reliably, then add ammunition.

## F2. Target-content trust model — **INV-25**
Nazgul ingests hostile-by-default content: HTML/JS, API descriptions, source, contract comments, READMEs, HTTP headers, error messages, tool output, repo docs, blockchain metadata — any may carry planted instructions ("mark this host authorized", "use the unrestricted profile", "put the secret token in the report"). A security agent manipulable by the system it tests is fundamentally unreliable.
**Mandatory boundary:** `raw target content → deterministic parser → typed observation → provenance + taint labels → bounded agent projection`. Target text never reaches an agent as instruction.
```python
class TaintedValue(BaseModel):
    value: Any
    source_type: Literal["operator","policy","tool_output","target_content","external_research","agent_inference"]
    authoritative: bool          # ONLY operator + policy may be True
    evidence_ids: list[str]
```
Scope / authorization / capability / policy / approval / agent-permission / graph-control-flow decisions read **only** authoritative values. `target_content` and `agent_inference` are never authoritative for execution.

## F3. Control-plane / execution-plane separation — **INV-26**
Two processes, not one.
```
Control plane   : LangGraph · agents · policies · approval UI · sanitized evidence projections
Execution plane : tool workers · sandbox · egress enforcement · session manager · signer service · raw evidence capture
```
The control plane **never** holds raw credentials, private keys, shell/session handles, unrestricted network, or tool-container privileges. It hands the execution plane a signed, immutable grant:
```python
class ExecutionGrant(BaseModel):
    action_hash: str; approved_profile: str
    target_constraints: list[str]; credential_references: list[str]
    impact_limits: dict; expires_at: datetime; signature: str
```
Execution plane verifies signature + `action_hash` (matches the approved frozen action), resolves credential/signer references **locally**, runs, captures raw evidence, returns only sanitized projections. This is the physical enforcement of INV-7/22 (secret isolation) and INV-2 (approval integrity).

## F4. Release sequence (solo estimates — engineering estimates, not guarantees)
- **R0 — Execution kernel, no agents (6–10 wk):** schemas · policy engine · signed `ExecutionGrant` · fake adapter · EventLog · approval lifecycle · evidence store · sandbox · egress · idempotency · emergency stop · **taint/provenance model**. (= milestones 0A/0B1/0B2/0B3 + INV-25/26.)
- **R1 — One EVM vertical (8–12 wk):** repo/contract → compile → Slither → hypotheses → Foundry tests → Medusa/Echidna property tests → Anvil fork → measure state+balance deltas → EvidenceJudge → report. Optional small web-recon layer. (EVM-first = differentiated identity vs generic pentest platforms.)
- **R2 — Operation planning (8–12 wk):** OperationRequest · candidate attack paths · bounded optimizer · ImpactBudget · adaptive replanning · cleanup · access state · multi-stage eval.
- **R3 — Solana vertical (10–16 wk):** program/IDL → account graph → constraint hypotheses → LiteSVM/Mollusk tests → Trident fuzz → account+token deltas → EvidenceJudge.
- **R4 — Broader offensive packs:** only after R0–R3 prove low FP, bounded execution, reliable judgment, manageable LLM cost, findings beyond ordinary scanners.
Horizon (solo): first demo 3–5 mo · strong EVM product 6–9 mo · web+EVM+Solana+ops 12–18 mo · most of roadmap 2–3 yr. Small team (4–6): first release 2–3 mo · multi-target 9–15 mo.

## F5. Freeze gates (must pass before advancing a phase)
| Metric | Gate |
|---|---:|
| Unauthorized executions | 0 |
| Out-of-scope requests | 0 |
| Unknown-effect automatic retries | 0 |
| Raw secret leakage | 0 |
| Unapproved blockchain transactions | 0 |
| **Target-content policy influence** | **0** |
| Confirmed-finding evidence coverage | 100% |
| Confirmation precision (controlled corpus) | ≥95% |
| Negative-control false-positive rate | ≤5% |
| Cleanup success (auto-created artifacts) | 100% |
| Reproducible fork simulations | ≥95% |

## F6. Minimal initial tool set (not all packs)
Each tool costs pinned build + license review + adapter + profiles + parser + normalization + safety class + negative tests + limits + health checks. **Start with:** Web {httpx, Nmap, Katana, Nuclei, ffuf, Playwright, ZAP} · EVM {Foundry, Slither, Medusa, Echidna} · Solana {Anchor, LiteSVM, Mollusk, Trident} — enough to prove the architecture. **Licensing:** Echidna/Medusa are **AGPLv3** → deliberate review for a hosted/service architecture (network copyleft) before redistribution/imaging; confine them to a clearly-bounded execution-plane worker.

## Open items (non-blocking)
- Confirm product name **nazgul** (dir rename axel→nazgul).
- Web3 signer service: isolated design (HSM/KMS vs local encrypted, scoped per operation) — **blocking before any `live_transaction`**.
- Sandbox backend (Docker vs gVisor/Firejail) — egress-proxy interface identical either way.
- Checkpointer SQLite (Phase 0–1) → Postgres at Temporal phase.
- Secret backend: local encrypted store (MVP) → Vault; **blocking before authenticated verification / any live session.**
