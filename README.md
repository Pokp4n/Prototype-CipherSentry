<div align="center">

<img src="ciphersentry/ui/assets/logo/cipher_shield.svg" alt="CipherSentry Logo" width="110">

# CipherSentry

### An Explainable Behavioural Ransomware Detection and Adaptive Containment System for Windows Endpoints

**DETECT · EXPLAIN · RESPOND**

![Platform](https://img.shields.io/badge/Platform-Windows-0078D4)
![Python](https://img.shields.io/badge/Python-3.12-3776AB)
![GUI](https://img.shields.io/badge/GUI-PySide6-41CD52)
![Database](https://img.shields.io/badge/Database-SQLite-003B57)
![Status](https://img.shields.io/badge/Status-FYP1_Research_Prototype-5BD9B1)

**Final Year Project | Project ID: 18021D | System Development**

Kulliyyah of Information and Communication Technology
International Islamic University Malaysia (IIUM)

</div>

---

<div align="center">
  <img src="docs/screenshots/m7-overview.png" alt="CipherSentry Overview Dashboard" width="100%">
  <p><em>CipherSentry desktop interface — FYP1 prototype.</em></p>
</div>

## 1. About CipherSentry

CipherSentry is a Windows desktop research prototype that combines behavioural ransomware detection, explainable risk assessment and safety-controlled adaptive containment.

The project addresses three main challenges:

- Distinguishing suspicious file behaviour from legitimate activities.
- Investigating the process responsible for suspicious file modifications.
- Providing understandable security decisions and appropriate responses.

CipherSentry aims to make suspicious file activities easier to investigate, security decisions easier to understand and ransomware detection concepts more accessible.

> CipherSentry is an academic research prototype, not a commercial antivirus or endpoint protection product.

## 2. Key Features

| Feature                      | Description                                                                                  |
| ---------------------------- | -------------------------------------------------------------------------------------------- |
| Behavioural Detection        | Monitors file activities within user-selected folders using multiple behavioural indicators. |
| Explainable Risk Assessment  | Presents risk scores, indicator contributions and supporting evidence.                       |
| Security Alerts              | Records suspicious activities and security assessments.                                      |
| Investigation                | Provides historical evidence, risk breakdowns and response records.                          |
| Process Attribution Research | Investigates Windows process correlation using experimental ETW evidence.                    |
| Adaptive Containment         | Supports safety-controlled responses within authorised Simulation Lab experiments.           |
| Learning Centre              | Provides educational modules and interactive knowledge assessments.                          |
| Simulation Lab               | Supports harmless, controlled behavioural experiments.                                       |

<div align="center">
  <img src="docs/screenshots/m7-investigation.png" alt="CipherSentry Investigation Interface" width="100%">
  <p><em>Explainable security decisions and historical evidence investigation.</em></p>
</div>

## 3. How It Works

CipherSentry analyses observed file activities within a ten-second observation window.

```mermaid
flowchart TD
    A[File Activity Monitoring] --> B[Behavioural Analysis]
    B --> C[Risk Assessment]
    C --> D[Explainable Security Decisions]
    D --> E[Response Policy and Safety Checks]
    D --> F[Local Evidence History]
    E --> G[Alert-only or Eligible Lab Response]
```

### Behavioural Indicators

| Indicator                   | Maximum Points |
| --------------------------- | -------------: |
| File modification frequency |             30 |
| Entropy change              |             35 |
| Repeated file operations    |             25 |
| Directory spread            |             10 |
| Process context             |    Descriptive |
| **Total**                   |        **100** |

### Risk Classification

| Risk Level | Score  |
| ---------- | ------ |
| Low        | 0–39   |
| Uncertain  | 40–74  |
| High       | 75–100 |

The frozen Policy A baseline combines four scored indicators with descriptive process context. Additional statistical and file-content evidence supports research and investigation.

Risk scores represent observed behavioural evidence, not the probability of ransomware infection.

## 4. Research and Evaluation

CipherSentry is developed through literature review, iterative development and controlled evaluation.

Its research foundation includes:

- Published studies on entropy and chi-square analysis.
- NapierOne offline file-content evaluation.
- ShieldFS research on behavioural detection and mitigation.
- RIFO dataset analysis.
- Research on ransomware detection and I/O overhead.

### Preliminary Results

The initial controlled behavioural evaluation consisted of 32 workload repetitions, including 18 benign and 14 ransomware-like scenarios.

| Metric    | Result |
| --------- | -----: |
| Accuracy  |  71.9% |
| Precision |  77.8% |
| Recall    |  50.0% |
| F1 Score  |  60.9% |

These preliminary results are based on controlled synthetic workloads and do not establish real-world ransomware detection accuracy.

Further research findings and evaluation details are available in the project documentation.

## 5. Technology Stack

| Technology     | Purpose                               |
| -------------- | ------------------------------------- |
| Python         | Core application and detection engine |
| PySide6 / Qt   | Native desktop interface              |
| QSS            | Interface styling                     |
| watchdog       | Filesystem monitoring                 |
| psutil         | Process and resource information      |
| SQLite         | Local evidence storage                |
| C# / .NET      | Experimental Windows ETW collector    |
| PyInstaller    | Windows executable packaging          |
| pytest         | Automated testing                     |
| GitHub Actions | Continuous integration                |

## 6. Getting Started

### Requirements

- Windows computer
- Python 3.12 with Python Launcher enabled
- Git (optional if downloading ZIP)
- Internet connection for initial setup

### Download CipherSentry

Clone the repository:

```powershell
git clone https://github.com/Pokp4n/Prototype-CipherSentry.git
cd Prototype-CipherSentry
```

Alternatively, select **Code > Download ZIP** on GitHub and extract the downloaded folder.

### Option A — Windows Setup (Recommended)

1. Double-click `setup_windows.bat` to install the required dependencies.
2. Double-click `run_windows.bat` to launch CipherSentry.

The setup is only required initially or when dependencies change. To reopen CipherSentry, simply run `run_windows.bat`.

### Option B — Manual Setup

Open PowerShell inside the project directory:

```powershell
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.venv\Scripts\python.exe -m pip check
```

Launch CipherSentry:

```powershell
.venv\Scripts\python.exe -m ciphersentry
```

### Windows Executable

Initial executable packaging is implemented using PyInstaller. Final standalone distribution and clean-machine validation remain planned for M8.

## 7. Safety and Research Scope

CipherSentry is designed for authorised academic research and controlled testing.

- Monitoring is restricted to user-selected folders.
- Ordinary folder monitoring operates in alert-only mode.
- Experimental ETW process candidates are not treated as verified writer identities.
- A High risk score alone does not authorise containment.
- Automatic suspension is restricted to eligible, verified application-owned Simulation Lab workers.
- Real-world ransomware detection and containment effectiveness have not yet been established.

Evidence is stored locally. Exported records and screenshots should be reviewed for sensitive information before sharing.

## 8. Development Status

| Component                        | Status                                  |
| -------------------------------- | --------------------------------------- |
| Behavioural detection engine     | Implemented                             |
| Explainable risk assessment      | Implemented                             |
| Local evidence and investigation | Implemented                             |
| Windows ETW integration          | Experimental implementation             |
| Safety-controlled containment    | Implemented within controlled-lab scope |
| Learning Centre                  | Implemented                             |
| Simulation Lab                   | Implemented                             |
| Settings redesign                | Planned                                 |
| Final executable validation      | Planned                                 |

**FYP1 checkpoint:** M7-C.3 — December 2026

Windows and Ubuntu continuous integration passed at the merged FYP1 checkpoint.

[View FYP1 validation results](https://github.com/Pokp4n/Prototype-CipherSentry/actions/runs/50475095472)

### Project Documentation

- [Feature Status](docs/FEATURE_STATUS.md)
- [Research Alignment](docs/RESEARCH_ALIGNMENT.md)
- [Evaluation Plan](docs/EVALUATION_PLAN.md)
- [Detection Validation](docs/DETECTION_VALIDATION_STEP3C.md)
- [RIFO Dataset Evaluation](docs/RIFO_DATASET_EVALUATION.md)
- [Validation Records](docs/VALIDATION.md)

## 9. Project Team

| Role                     | Name                                                                     |
| ------------------------ | ------------------------------------------------------------------------ |
| Developer and Researcher | Wan Zul 'Irfan Bin Wan Zulkifli — [Pokp4n](https://github.com/Pokp4n)    |
| Developer and Researcher | Muhammad Ammar Amsyar Bin Mohd Azhar — [sy4rs](https://github.com/sy4rs) |
| Project Supervisor       | Assoc. Prof. Ts. Dr. Hafizah Binti Mansor                                |

**Institution:** International Islamic University Malaysia (IIUM)
**Faculty:** Kulliyyah of Information and Communication Technology (KICT)
**Project ID:** 18021D
**Category:** System Development

### Acknowledgement

AI-assisted tools supported selected development, research, testing and documentation activities. The project team remains responsible for reviewing, validating and maintaining the implementation and research findings.

---

<div align="center">

**CipherSentry**

Detect with evidence. Explain with clarity. Respond with care.

Developed as an academic Final Year Project at IIUM.

</div>
