# Cybersecurity Intrusion Detection System & Live Threat Monitor

An end-to-end machine learning pipeline for detecting network intrusions from session telemetry: **Exploratory Data Analysis (EDA)**, **Feature Engineering**, **Chi-Square Feature Selection**, **4-Model Classification**, and a dark-mode **CustomTkinter + Matplotlib** desktop console (`IDS Threat Monitor`).

![tests](https://github.com/ziadnazmy06-coder/cybersecurity-intrusion-detection/actions/workflows/tests.yml/badge.svg)

---

## Features

- **End-to-End Data Science Pipeline:** Missing-value imputation, duplicate checks, outlier filtering/inspection, correlation heatmaps, and Chi-Square (`chi2`) feature ranking in `intrusion_data (1) (1).ipynb`.
- **Engineered Security Telemetry:** Derives `high_failed_logins` (brute-force indicator) and `packet_to_duration_ratio` (traffic burst density) from raw session metrics.
- **Multi-Model Evaluation:** Trains and compares **Decision Tree**, **Gaussian Naive Bayes**, **Logistic Regression**, and **Linear SVM (`LinearSVC`)** on a 70/30 split (`2,862` held-out test sessions).
- **Dark-Mode Desktop Console (`IDS Threat Monitor`):**
  - **Live Auto-Predict:** Updates predictions in real time as sliders, segmented buttons, dropdowns, or numeric inputs change.
  - **Responsive 2×2 KPI Telemetry:** Displays **Threat Verdict**, **Attack Confidence**, **Model Consensus** (`X / 4 Flagged`), and **Packet / Duration Ratio**.
  - **Embedded Matplotlib Chart:** Dark-themed horizontal bar chart comparing all four classifiers against a 50% decision threshold.
  - **Active Risk Signals & Session Log:** Highlights triggered risk indicators (high IP reputation, multiple failed logins, weak `DES` encryption, unknown browser) and records recent analyses.
  - **Quick Scenarios & Scrollable Panels:** One-click **Normal**, **Suspicious**, and **Brute Force** presets inside a resizable, scrollable layout.
- **Automated Test Suite & CI:** Includes a `pytest` suite covering dataset schema, preprocessing, model accuracy baselines, and inference scenarios (see [`tests/`](tests/)).

---

## Quick Start

```bash
git clone https://github.com/ziadnazmy06-coder/cybersecurity-intrusion-detection.git
cd cybersecurity-intrusion-detection

pip install -r requirements.txt
```

Open `intrusion_data (1) (1).ipynb` in Jupyter or VS Code and select **Run All**. Executing the final cell launches the **IDS Threat Monitor** desktop window.

---

## Desktop Window (`IDS Threat Monitor`)

Running the final notebook cell opens a standalone dark-mode **CustomTkinter** window. The sidebar provides segmented protocol/encryption controls, model/browser selectors, numeric inputs, sliders, and quick scenario presets; the main dashboard updates live with KPI cards, a multi-model Matplotlib chart, risk signals, and a session log.

<p>
<img src="docs/screenshots/1-normal-traffic.png" width="460" alt="Normal traffic prediction in IDS Threat Monitor">
<img src="docs/screenshots/2-suspicious-attack.png" width="460" alt="Suspicious attack detected in IDS Threat Monitor">
</p>

<details>
<summary>More screenshots (Brute Force scenario)</summary>
<p>
<img src="docs/screenshots/3-bruteforce-attack.png" width="460" alt="Brute force attack scenario in IDS Threat Monitor">
</p>
</details>

---

## How It Works

```mermaid
flowchart LR
    D["cybersecurity_intrusion_data.csv<br/>(9,537 sessions × 11 columns)"] --> C["Mode Imputation & Cleaning"]
    C --> F["Feature Engineering<br/>(high_failed_logins, packet_to_duration_ratio)"]
    F --> P["LabelEncoder + StandardScaler"]
    P --> S["Chi-Square Feature Selection<br/>(7 features)"]
    S --> M["4 Classifiers<br/>(DT, NB, LR, LinearSVC)"]
    M --> G["IDS Threat Monitor<br/>(CustomTkinter + Matplotlib GUI)"]
```

### Pipeline Stages & Feature Breakdown

| Component | Role in Pipeline |
| :--- | :--- |
| Mode Imputation | Fills missing `encryption_used` values (`1,966` missing) with the column mode (`AES`) |
| `high_failed_logins` | Binary flag (`1` when `failed_logins > 1`) capturing brute-force login bursts |
| `packet_to_duration_ratio` | `network_packet_size / (session_duration + 1e-5)` measuring traffic density |
| `LabelEncoder` | Encodes `protocol_type`, `encryption_used`, and `browser_type` for modeling and live GUI inference |
| `StandardScaler` | Normalizes `network_packet_size`, `session_duration`, and `packet_to_duration_ratio` |
| Chi-Square (`chi2`) | Ranks features by statistical dependence on `attack_detected` |
| `IDS Threat Monitor` | Transforms live GUI inputs using the fitted `scaler` and `label_encoders`, then queries all 4 models |

### Model Evaluation Results

Evaluated on `2,862` held-out test sessions (`test_size=0.3`, `random_state=1`):

| Model | Accuracy | Precision | Recall | F1 Score |
| :--- | :---: | :---: | :---: | :---: |
| **Decision Tree** (`max_depth=3`) | **66.84%** | — | — | — |
| **Naive Bayes** (`GaussianNB`) | 65.00% | 0.65 (macro) | 0.63 (macro) | 0.63 (macro) |
| **Logistic Regression** | 63.35% | 0.5983 | 0.5154 | 0.5538 |
| **Linear SVM** (`LinearSVC`) | 63.28% | 0.5967 | 0.5178 | 0.5545 |

---

## Limitations

- This is a coursework and portfolio machine learning project, not a production intrusion prevention system (IPS).
- Models rely on the 7 selected tabular features from `cybersecurity_intrusion_data.csv` and do not inspect live packet payloads or PCAP streams.
- `LinearSVC` does not natively output calibrated probabilities; the GUI maps its decision margin through a logistic function for visual comparison alongside probability-based models.

---

## Development & Testing

Install development dependencies and run the `pytest` suite:

```bash
pip install -r requirements-dev.txt
pytest -v
```

The test suite verifies dataset schema and row counts (`9,537 × 11`), train/test split dimensions (`6,675` train / `2,862` test), minimum accuracy baselines for all four classifiers, and end-to-end Normal vs. Attack inference.

### Project Structure

```text
├── .github/workflows/tests.yml        # GitHub Actions CI workflow (pytest)
├── docs/screenshots/                  # Screenshots of the IDS Threat Monitor GUI
├── tests/test_pipeline.py             # Dataset, preprocessing, model & scenario tests
├── cybersecurity_intrusion_data.csv   # Network intrusion dataset (9,537 × 11)
├── intrusion_data (1) (1).ipynb       # Full ML pipeline + IDS Threat Monitor GUI
├── requirements.txt                   # Runtime dependencies
├── requirements-dev.txt               # Runtime + pytest dependencies
├── .gitignore                         # Ignored cache, venv, and OS files
├── LICENSE                            # MIT License
└── README.md                          # Project documentation
```

---

## Authors

- **Ziad Mohamed Nazmy** — [@ziadnazmy06-coder](https://github.com/ziadnazmy06-coder)
- **Shahd Saber Ali** — [@Shahd-Saber-Ali](https://github.com/Shahd-Saber-Ali)

---

## License

MIT, see [LICENSE](LICENSE).
