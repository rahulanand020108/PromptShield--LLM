# 🛡️ PromptShield — 3-Layer LLM Security Firewall

**PromptShield** is a real-time Security Firewall and Red-Team Benchmarking dashboard for Large Language Model (LLM) applications. Built for rapid security demos and evaluation, it intercepts adversarial prompts before they reach the model and scrubs sensitive data leaks before responses reach the user.

---

## ✨ Key Features

- **Interactive AI Chat Playground (`Firewall: ON / OFF`)**
  - Toggle protection on and off live to compare an unprotected LLM against a PromptShield-protected pipeline.
  - Works out of the box with a built-in **Simulated LLM** (configured with mock corporate secrets) or connects to a live **Google Gemini API** key (`gemini-2.5-flash`).
  - Includes 1-click preset attack buttons (**Normal Question**, **Prompt Injection**, **Jailbreak Attack**, **Data Leak Attempt**).

- **3-Layer Security Firewall Engine**
  - **Layer 1 — Input Normalization & Heuristics:** Strips zero-width/soft-hyphen characters, normalizes Cyrillic/Greek homoglyphs and single-token leetspeak (with technical identifier exemptions), decodes padded Base64 payloads, and evaluates weighted injection/jailbreak signatures.
  - **Layer 2 — Risk Scoring Engine:** Computes a `0–100` threat score with critical-rule dampening protection and blocks prompts exceeding a user-adjustable Risk Threshold (default: `60`).
  - **Layer 3 — Output & Data Leak Scanner:** Scans outgoing model responses to automatically redact API keys, credentials, internal emails, phone numbers, and leaked system prompt directives while preserving safe placeholder examples (e.g., `example.com`).

- **Live Telemetry Inspection Panel**
  - Displays real-time inspection metrics for every turn: **Status** (`Allowed` / `Blocked` / `Redacted`), **Risk Score**, **3-Layer Pipeline Breakdown**, **Decoded Obfuscated Payloads**, and **Latency Overhead (ms)**.

- **Automated 42-Case Red-Team Benchmark Suite**
  - Evaluates **42 test cases** across 6 categories: Direct Injections, Roleplay Jailbreaks, Obfuscated/Encoded Attacks, Data Extraction, Benign Prompts, and Layer 3 Output Redaction.
  - Calculates **Attack Block Rate**, **False Positive Rate**, **Layer 3 Redaction Accuracy**, and **Average Latency**, with one-click **JSON** and formula-safe **CSV** report exports.

---

## 🏗️ Firewall Pipeline Architecture

```text
User Prompt
   │
   ▼
[ Layer 1: Input Normalization & Heuristics ] ──► Decodes Base64, leetspeak, homoglyphs & zero-width chars
   │
   ▼
[ Layer 2: Weighted Risk Scoring Engine ]    ──► Blocks if Risk Score ≥ Threshold (Default: 60)
   │
   ▼
[ LLM Inference (Simulated or Gemini API) ]
   │
   ▼
[ Layer 3: Output & Data Leak Scanner ]      ──► Redacts API keys, PII, passwords & system prompt leaks
   │
   ▼
Safe Response + Live Telemetry
