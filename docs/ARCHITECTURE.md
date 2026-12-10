# WAVSAF Architecture

## 1. Executive Overview

The **Web Application Vulnerability Scanning and Assessment Framework (WAVSAF)** is an extensible, modular orchestration platform designed to automate, correlate, verify, and assess findings from multiple Dynamic Application Security Testing (DAST) scanners. Built as part of an MSc dissertation investigation, WAVSAF specifically addresses critical gaps in automated vulnerability assessment:

1. **Recall Enhancement (RQ1):** Combining heterogeneous scanning engines to maximise attack-surface coverage and vulnerability discovery rates beyond what any single tool achieves.
2. **Precision and False-Positive Reduction (RQ2):** Implementing automated, targeted, non-destructive re-verification routines to distinguish genuine vulnerabilities from scanner noise.
3. **Taxonomy and Standardisation (RQ3):** Mapping diverse scanner outputs to the **OWASP Top 10:2025** framework and **CWE (Common Weakness Enumeration)**, scored with **CVSS 4.0**, identifying structural blind spots in automated DAST methodologies.

The architecture strictly adheres to a **two-machine ARM64 model**:
- **Development Workstation (macOS arm64):** Static analysis, unit tests, mock-driven validation, code maintenance.
- **Execution & Runtime Host (Kali Linux aarch64):** Native scanner orchestration, containerised target environments (Juice Shop, DVWA, WebGoat), empirical evaluation, and local reporting.

---

## 2. Pipeline Flow and System Architecture

WAVSAF processes vulnerability data through a unidirectional, multi-stage pipeline:

```mermaid
flowchart TD
    Config["Configuration & Target Guard\n(allowlist.yaml, tools.yaml, profiles)"] --> GuardCheck{"Target Guard\nValidation"}
    GuardCheck -->|Allowed| Orch["Async Orchestrator\n(orchestrator.py)"]
    GuardCheck -->|Disallowed| Abort["Abort: TargetNotAllowedError"]

    subgraph ScannerEngines ["Heterogeneous DAST Engines"]
        ZAP["OWASP ZAP"]
        Nuclei["Nuclei"]
        Wapiti["Wapiti"]
        Nikto["Nikto"]
        Recon["WhatWeb & testssl.sh"]
    end

    Orch --> ZAP
    Orch --> Nuclei
    Orch --> Wapiti
    Orch --> Nikto
    Orch --> Recon

    ZAP --> RawOut["Raw Scanner Artifacts\n(runs/<scan_id>/raw/)"]
    Nuclei --> RawOut
    Wapiti --> RawOut
    Nikto --> RawOut
    Recon --> RawOut

    RawOut --> Adapters["Engine Adapters\n(wavsaf/adapters/*)"]
    Adapters --> Norm["Normalisation Engine\n(analysis/normalise.py)"]
    Norm --> OWASP["OWASP 2025 & CWE Mapper\n(analysis/owasp_map.py)"]
    OWASP --> Correlate["Cross-Engine Correlator\n(analysis/correlate.py)"]
    Correlate --> Verify["Targeted Verifier\n(sqlmap, dalfox)\n(analysis/verify.py)"]
    Verify --> Score["CVSS 4.0 Scorer\n(analysis/score.py)"]

    Score --> Storage["SQLAlchemy Storage\n(storage/repository.py)"]
    Storage --> Reporting["Reporting Engine\n(HTML, PDF, JSON)"]
    Storage --> Dashboard["Local Web Dashboard\n(FastAPI / 127.0.0.1)"]
```

### Stage Pipeline Walkthrough
1. **Target Validation:** Before executing any network operations, the target URL is verified by `TargetGuard` against `config/allowlist.yaml`.
2. **Scanner Execution:** The `Orchestrator` dispatches engine adapters asynchronously according to the selected profile (`quick`, `full`, `api`), enforcing concurrency limits and rate-limiting.
3. **Artifact Persistence:** Raw CLI/API outputs are saved to `runs/<scan_id>/raw/<engine>/` for auditability and fixture generation.
4. **Normalisation & Mapping:** Raw outputs are converted into unified `Finding` Pydantic models. URLs are canonicalised, parameters extracted, and CWEs resolved to OWASP Top 10:2025.
5. **Correlation & Deduplication:** Findings across engines targeting identical components are merged. Confidence scores are adjusted based on multi-engine agreement.
6. **Automated Verification:** Candidate injection findings (e.g., SQLi, XSS) trigger isolated, non-destructive secondary verification runs using specialised tools (sqlmap, dalfox).
7. **CVSS 4.0 Scoring:** Base CVSS metrics are computed from weakness attributes, exploitability parameters, and verification outcomes.
8. **Storage & Dissemination:** Canonical scans and findings are persisted to SQLite/PostgreSQL, rendered into printable HTML/PDF reports, and surfaced in the local FastAPI dashboard.

---

## 3. Module Descriptions

### `wavsaf/guard.py`: Target Allow-List Enforcement
- **Purpose:** Acts as the primary security firewall preventing accidental out-of-scope scanning.
- **Mechanism:** Parses `config/allowlist.yaml`, extracts target hostnames and ports, resolves hostnames to IPs via DNS, and validates both hostname and IP against strict whitelists (defaults to `127.0.0.1` and `localhost`).
- **Safety Guarantee:** If any outbound request points to an unapproved destination, `TargetNotAllowedError` is raised immediately, halting execution.

### `wavsaf/models.py`: Unified Finding and Scan Schemas
- **Purpose:** Defines the single source of truth for scan data structures using Pydantic v2.
- **Key Models:**
  - `Finding`: Captures normalised vulnerability data (`title`, `vuln_class`, `url`, `method`, `parameter`, `evidence`, `cwe_id`, `owasp_2025`, `engines`, `confidence`, `verification`, `cvss_vector`, `cvss_score`, `severity`, `remediation`).
  - `EngineRun`: Tracks individual scanner execution metadata, versions, run status, and timing.
  - `Scan`: Aggregates the root scan target, profile, engine runs, reconnaissance data, and findings.
- **Enums:** `Confidence` (`low`, `medium`, `high`), `Verification` (`verified`, `suppressed`, `not_applicable`, `needs_review`), `Severity` (`critical`, `high`, `medium`, `low`, `info`), `EngineRunStatus`.

### `wavsaf/tools.py`: Scanner Discovery & Health Verification
- **Purpose:** Decouples tool execution from hardcoded filesystem paths.
- **Mechanism:** Inspects `config/tools.yaml` for binary configurations and fallback paths, checks availability on the system `$PATH`, queries tool versions using regular expressions, and returns architecture-aware status reports (`check_all_tools`).

### `wavsaf/adapters/`: Engine Adapter Pattern
- **Purpose:** Normalises heterogeneous scanners into a uniform programmatic interface.
- **Base Class (`EngineAdapter`):**
  - Requires implementing `name`, `version()`, and `async run(...)`.
  - Automatically invokes `_check_target()` before launching any subprocess or API call.
- **Built-in Adapters:**
  - `zap.py`: Interacts with OWASP ZAP API daemon (spider, active scan, alerts extraction).
  - `nuclei.py`: Executes Nuclei with targeted YAML template suites and JSON export.
  - `wapiti.py`: Drives Wapiti modular audits, parsing JSON report exports.
  - `nikto.py`: Executes Nikto web server scans, extracting server configuration findings.

### `wavsaf/analysis/normalise.py`: Canonicalisation & Normalisation
- **Purpose:** Prepares heterogeneous scanner outputs for reliable deduplication.
- **Techniques:**
  - URL Normalisation: Standardises schemes, normalises host casing, strips default ports (80, 443), strips trailing slashes, and sorts query string parameters alphabetically.
  - Parameter Extraction: Isolates affected parameters from GET query strings, POST bodies, or JSON payloads.
  - Severity Normalisation: Harmonises proprietary engine scales (e.g., ZAP 0-3, Nuclei info-critical) into standard `Severity` buckets.

### `wavsaf/analysis/owasp_map.py`: OWASP Top 10:2025 Mapping
- **Purpose:** Bridges raw scanner IDs and CWE identifiers to the OWASP Top 10:2025 standard.
- **Mechanism:** Consults `config/owasp2025_cwe.yaml` to categorize findings into categories A01 through A10 (e.g., CWE-89 $\rightarrow$ A03: Injection, CWE-79 $\rightarrow$ A03: Injection, CWE-200 $\rightarrow$ A02: Cryptographic Failures / A01: Broken Access Control).

### `wavsaf/analysis/correlate.py`: Cross-Engine Deduplication
- **Purpose:** Merges findings from multiple scanners targeting the identical root defect.
- **Logic:** Evaluates syntactic and semantic equivalence:
  1. Exact matching: `(canonical_url, method, parameter, cwe_id)`.
  2. Relaxed matching: `(canonical_url, parameter, vuln_class)` when CWE IDs differ slightly across engine taxonomies.
- **Aggregation:** Combines engine references, preserves distinct evidence strings, and elevates confidence when multiple independent engines corroborate the issue.

### `wavsaf/analysis/verify.py`: Active Verification Step
- **Purpose:** Re-tests suspected findings using specialised single-purpose tools to eliminate false positives.
- **Mechanism:**
  - SQL Injection candidates $\rightarrow$ `sqlmap` verification in read-only batch mode (`--batch`, `--level=1`, `--risk=1`, no dump flags).
  - XSS candidates $\rightarrow$ `dalfox` verification (`dalfox url`, non-destructive DOM validation).
- **Outcomes:** Updates the `verification` field to `verified`, `suppressed`, `not_applicable`, or `needs_review`.

### `wavsaf/analysis/score.py`: CVSS 4.0 Scoring
- **Purpose:** Computes standard CVSS 4.0 vectors and scores.
- **Mechanism:** Evaluates Attack Vector (AV), Attack Complexity (AC), Attack Requirements (AT), Privileges Required (PR), User Interaction (UI), and Impact metrics (VC, VI, VA, SC, SI, SA). Verification status adjusts Exploitability confidence.

### `wavsaf/storage/`: Database Persistence Layer
- **Purpose:** Persistent storage for historical scans, engine runs, and vulnerability findings.
- **Implementation:** SQLAlchemy 2.0 ORM with asynchronous/synchronous session support. Defaults to SQLite (`wavsaf.db`) for lightweight local usage, fully compatible with PostgreSQL.

### `wavsaf/orchestrator.py`: Async Execution Engine
- **Purpose:** Coordinates parallel execution of scanning engines according to configured resource profiles.
- **Features:** Rate limiting, execution timeouts, stdout/stderr logging, raw artifact isolation, and graceful failure isolation (ensuring that failure in one tool does not abort the entire pipeline).

### `wavsaf/reporting/`: Report Generation
- **Purpose:** Generates executive and technical reports in multiple formats.
- **Components:**
  - `render.py`: Compiles Jinja2 templates.
  - `report.html.j2`: Print-optimised HTML5 vulnerability report.
  - WeasyPrint integration: Produces professional, publication-quality PDF documents with CSS Paged Media formatting.
  - JSON Serialiser: Exports machine-readable scan archives for downstream CI/CD or data analytics.

### `wavsaf/dashboard/`: Local Web Interface
- **Purpose:** Local graphical interface for scanning, monitoring, and comparative analysis.
- **Implementation:** FastAPI application running exclusively on `127.0.0.1`.
- **Pages & Templates:** Base layout, system overview with KPI tiles, scan details with Chart.js visualisations, finding inspection, side-by-side scan comparison, and new scan submission.

### `wavsaf/eval/`: Empirical Evaluation Framework
- **Purpose:** Evaluates DAST efficacy against vulnerable benchmark targets.
- **Components:**
  - `ground_truth/`: Authoritative YAML datasets for Juice Shop, DVWA, and WebGoat.
  - `metrics.py`: Calculates Precision, Recall, F1-Score, and False Positive Rates per engine and for the correlated ensemble.
  - `run_experiments.py`: Automated test harness executing comparative matrix scans.

---

## 4. Correlation Rules Explanation

Cross-scanner correlation is central to answering **RQ1** (*Does correlating multiple engines improve recall over the best single engine?*). DAST scanners describe vulnerabilities with different vocabularies, varying URL representations, and differing severity classifications.

### Correlation Matching Levels
1. **Primary Key Match (Strict):**
   $$\text{Match} \iff \text{Canonical}(URL_A) = \text{Canonical}(URL_B) \land \text{Method}_A = \text{Method}_B \land \text{Param}_A = \text{Param}_B \land \text{CWE}_A = \text{CWE}_B$$
   When all four match, the findings represent the identical vulnerability instance.

2. **Secondary Key Match (Relaxed Vuln Class):**
   Certain scanners misclassify specific CWEs (e.g., ZAP labeling an issue as generic CWE-20 *Input Validation*, while Nuclei identifies CWE-79 *Cross-site Scripting*).
   $$\text{Match} \iff \text{Canonical}(URL_A) = \text{Canonical}(URL_B) \land \text{Param}_A = \text{Param}_B \land \text{Class}_A = \text{Class}_B$$
   where $\text{Class}$ is the normalised vulnerability family (`xss`, `sqli`, `header_missing`, `csrf`, `idor`).

3. **URL Normalisation Rules:**
   - Case normalization on scheme and domain (`HTTP://LocalHost:3000` $\rightarrow$ `http://localhost:3000`).
   - Removal of default ports (`:80` for HTTP, `:443` for HTTPS).
   - Parameter ordering: `?b=2&a=1` $\rightarrow$ `?a=1&b=2`.
   - Trailing slash stripping: `/api/users/` $\rightarrow$ `/api/users`.

### Multi-Engine Aggregation Behaviour
- **Engines List:** Merged into a unified list (e.g., `["zap", "nuclei"]`).
- **Engine References:** Retains scanner-specific alert codes/rule IDs.
- **Evidence Preservation:** Evidence strings are concatenated with tool attribution tags.
- **Confidence Elevation:**
  - 1 engine: `Confidence.LOW` or engine default.
  - 2 independent engines: Elevates to `Confidence.MEDIUM`.
  - 3+ engines: Elevates to `Confidence.HIGH`.

---

## 5. Verification Rules Explanation

Automated verification directly addresses **RQ2** (*Does automated verification reduce false positives without losing true positives?*). Many DAST scanners flag issues based on heuristic response patterns or generic signatures, leading to high false-positive rates.

### Verification Strategy
Verification does **not** perform intrusive penetration testing or exploitation. Instead, it dispatches isolated, minimal, deterministic probes to validate vulnerability existence:

| Vulnerability Class | Verification Tool | Verification Invocation & Guardrails | Success Condition |
| :--- | :--- | :--- | :--- |
| **SQL Injection (`sqli`)** | `sqlmap` | `--batch --level=1 --risk=1 --technique=BEUST --smart --headers=...` (No `--dump`, `--sql-query`, `--os-shell`) | Detection of verifiable timing differential, boolean difference, or error condition. |
| **Cross-Site Scripting (`xss`)** | `dalfox` | `dalfox url <target> --silence --mining-dict=false --deep-domxss=true` | Verifiable payload reflection and execution context confirmation. |
| **Security Headers** | WAVSAF Guard Probe | Direct lightweight HTTP request checking header presence/absence deterministically. | Response headers confirm absence of CSP, X-Frame-Options, etc. |
| **Other Categories** | N/A | No automated verifier defined. Marked `not_applicable`. | Human review flag maintained. |

### Verification State Transitions
- **`verified`**: The verification tool independently replicated the vulnerability using deterministic non-destructive criteria.
- **`suppressed`**: The verification tool executed a targeted assessment and confirmed the target is not vulnerable. The finding is sequestered from the executive summary and placed in the Suppressed Appendix.
- **`needs_review`**: Verification encountered a timeout, HTTP 5xx error, or anti-automation challenge.
- **`not_applicable`**: Vulnerability class has no automated re-test harness.

---

## 6. Safety Model

WAVSAF is engineered with safety as an absolute, non-negotiable architectural invariant:

1. **Target Allow-List Enforcement:**
   Every tool execution, HTTP request, or verification probe passes through `TargetGuard.check(url)`. The allow-list (`config/allowlist.yaml`) requires explicit host-port tuples. Requests outside this list fail immediately with `TargetNotAllowedError`.
2. **Strict Host Resolution:**
   DNS hostnames are resolved to physical IP addresses and checked against allow-listed IPs. This eliminates bypasses via localhost aliases or redirection tricks.
3. **Exploitation Prohibition:**
   Tools must only execute *proof-of-detection* probes. No module may execute:
   - Data exfiltration, table dumping, or file retrieval.
   - Remote code execution shells (`--os-shell`, `--os-cmd`).
   - Denial of Service stress testing or volumetric payload floods.
4. **Network and Process Bounds:**
   - Engines are governed by strict timeouts (configurable per profile; defaults: Quick = 300s, Full = 1800s).
   - Rate limits are imposed on every adapter (default 10 req/s) to avoid resource exhaustion on target containers.
5. **Localhost Web Interface Binding:**
   The dashboard FastAPI application binds exclusively to `127.0.0.1`, forbidding external network exposure.

---

## 7. How to Add a New Engine Adapter

Adding a new DAST scanner into WAVSAF requires four straightforward steps:

### Step 1: Register Tool in `config/tools.yaml`
Add tool discovery parameters and version extraction regex:
```yaml
  - name: NewScanner
    binary: newscannertool
    version_cmd: ["newscannertool", "--version"]
    version_regex: "v?(\\d+\\.\\d+\\.\\d+)"
```

### Step 2: Implement Adapter in `wavsaf/adapters/newscanner.py`
Subclass `EngineAdapter` and implement the abstract methods:
```python
from __future__ import annotations
from pathlib import Path
import logging
from wavsaf.adapters.base import EngineAdapter
from wavsaf.models import Finding, Severity, Confidence

logger = logging.getLogger(__name__)

class NewScannerAdapter(EngineAdapter):
    @property
    def name(self) -> str:
        return "newscanner"

    async def version(self) -> str:
        # Query binary version or return cached metadata
        return "1.0.0"

    async def run(
        self,
        target: str,
        scan_id: str,
        out_dir: Path,
        *,
        rate_limit: int = 10,
        timeout: int = 1800,
        extra: dict[str, object] | None = None,
    ) -> list[Finding]:
        # ALWAYS check target first
        self._check_target(target)
        out_dir.mkdir(parents=True, exist_ok=True)
        raw_output_file = out_dir / "output.json"

        # Execute process asynchronously via subprocess or API
        # ...
        
        # Parse output into unified Finding objects
        findings: list[Finding] = []
        # Normalise and append findings...
        return findings
```

### Step 3: Register Adapter in Orchestrator
In `wavsaf/orchestrator.py`, register the adapter in the engine factory mapping:
```python
from wavsaf.adapters.newscanner import NewScannerAdapter

ENGINE_MAP = {
    "zap": ZapAdapter,
    "nuclei": NucleiAdapter,
    "wapiti": WapitiAdapter,
    "nikto": NiktoAdapter,
    "newscanner": NewScannerAdapter,
}
```

### Step 4: Add Unit Tests with Mock Output Fixtures
Capture realistic scanner output from Kali Linux and save it to `tests/fixtures/newscanner/`. Create `tests/test_newscanner.py` verifying that the adapter parses output accurately into the `Finding` schema without requiring live binary execution.

---

## 8. Limitations

While WAVSAF significantly improves automated assessment workflows, several structural limitations of DAST must be acknowledged:

1. **Stateful and Multi-Step Business Logic:**
   Automated DAST engines struggle with intricate multi-stage workflows (e.g., shopping cart checkout sequences, multi-step financial transfers) requiring domain-specific semantic understanding.
2. **Deep Session State & Multi-Factor Authentication:**
   Complex authentication regimes (OAuth2, TOTP MFA, CAPTCHAs) impede automated crawling and spidering without pre-authenticated session tokens or custom headless browser drivers.
3. **Out-of-Band (OOB) Vulnerabilities:**
   Vulnerabilities that do not manifest in the immediate HTTP response (e.g., blind SSRF or asynchronous second-order SQL injection) require out-of-band interaction servers (e.g., ProjectDiscovery Interactsh), which are limited in isolated local offline test environments.
4. **Execution Time vs. Coverage Tradeoff:**
   Running full active scans across multiple engines simultaneously increases assessment duration significantly. Smart profile selection and asynchronous coordination mitigate this, but exhaustive testing remains time-intensive.
5. **Code Context Blindness:**
   Unlike SAST or IAST, DAST engines cannot observe backend server source code or execution traces. A finding's underlying source code root cause must be inferred from external HTTP behavioural anomalies.
