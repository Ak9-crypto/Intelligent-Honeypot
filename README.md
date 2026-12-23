\# Intelligent Honeypot Monitoring \& Attack Pattern Analysis System



A Python-based cybersecurity project designed to monitor honeypot events, analyze suspicious activities, identify recurring attack patterns, calculate heuristic risk scores, and generate defensive recommendations.



\## Project Overview



The \*\*Intelligent Honeypot Monitoring \& Attack Pattern Analysis System\*\* aims to provide a lightweight monitoring and analysis platform for understanding suspicious activities collected through honeypot logs.



The system processes security events, categorizes attacker activities, evaluates their risk, stores information in an SQLite database, remembers recurring patterns, and presents results through a Flask dashboard.



\## Key Features



\- \*\*Log Parsing:\*\* Converts JSONL security logs into structured events.

\- \*\*Cowrie Log Adapter:\*\* Supports parsing and filtering Cowrie-formatted events.

\- \*\*Event Classification:\*\* Categorizes authentication, command execution, and connection activities.

\- \*\*Risk Analysis:\*\* Assigns explainable heuristic risk scores to security events.

\- \*\*Persistent Attack Pattern Memory:\*\* Tracks recurring activities using source IP and activity.

\- \*\*Duplicate Detection:\*\* Uses SHA-256 fingerprints to prevent duplicate event storage.

\- \*\*Defensive Recommendations:\*\* Generates rule-based security recommendations.

\- \*\*SQLite Database:\*\* Maintains events, attack patterns, and processing records.

\- \*\*Flask Dashboard:\*\* Displays event statistics, recent events, patterns, and recommendations.



\## System Architecture



```text

Honeypot Logs / Simulated Events

&#x20;             |

&#x20;             v

&#x20;      Log Parser

&#x20;             |

&#x20;             v

&#x20;      Cowrie Adapter

&#x20;             |

&#x20;             v

&#x20;     Event Classifier

&#x20;             |

&#x20;             v

&#x20;       Risk Engine

&#x20;             |

&#x20;             v

&#x20;  Attack Pattern Memory

&#x20;             |

&#x20;             v

&#x20;Recommendation Engine

&#x20;             |

&#x20;             v

&#x20;       SQLite Database

&#x20;             |

&#x20;             v

&#x20;      Flask Dashboard

```



\## Technology Stack



| Technology | Purpose |

|---|---|

| Python | Core development |

| Flask | Web dashboard |

| SQLite | Data storage |

| JSON / JSONL | Security event handling |

| HTML / CSS | Dashboard interface |

| Git \& GitHub | Version control |



\## Project Structure



```text

Intelligent-Honeypot/

│

├── analyzer/

│   ├── parser.py

│   ├── classifier.py

│   ├── risk\_engine.py

│   ├── pattern\_engine.py

│   ├── cowrie\_adapter.py

│   └── pipeline.py

│

├── dashboard/

│   ├── app.py

│   ├── templates/

│   └── static/

│

├── database/

│   ├── database.py

│   └── verify\_database.py

│

├── recommendations/

│   ├── engine.py

│   └── rules.json

│

├── data/

│   ├── raw/

│   ├── processed/

│   └── backups/

│

├── tests/

├── docs/

├── honeypot/

├── requirements.txt

├── .gitignore

└── README.md

```



\## Installation



\### 1. Clone the repository



```cmd

git clone https://github.com/Ak9-crypto/Intelligent-Honeypot.git

```



\### 2. Enter the project directory



```cmd

cd Intelligent-Honeypot

```



\### 3. Create a virtual environment



```cmd

python -m venv .venv

```



\### 4. Install dependencies



```cmd

.venv\\Scripts\\python.exe -m pip install -r requirements.txt

```



\## Running the System



\### Process simulated security events



```cmd

.venv\\Scripts\\python.exe analyzer\\pipeline.py data\\raw\\sample\_events.jsonl simulated

```



\### Test the Cowrie-format adapter



```cmd

.venv\\Scripts\\python.exe analyzer\\cowrie\_adapter.py data\\raw\\cowrie.jsonl

```



\### Process simulated Cowrie-format events



```cmd

.venv\\Scripts\\python.exe analyzer\\pipeline.py data\\raw\\cowrie.jsonl cowrie\_test

```



\### Start the Flask dashboard



```cmd

.venv\\Scripts\\python.exe dashboard\\app.py

```



Open the dashboard in your browser:



```text

http://127.0.0.1:5000

```



\## Attack Pattern Memory



One of the main contributions of this project is its persistent attack pattern tracking mechanism.



The system identifies patterns using:



\- Source IP address

\- Activity type

\- Total occurrence count

\- First observed timestamp

\- Last observed timestamp

\- Pattern status



It distinguishes between:



\- \*\*New Pattern:\*\* Activity observed for the first time.

\- \*\*Repeated Pattern:\*\* Previously observed activity detected again.



This information helps identify recurring suspicious behavior across multiple processing sessions.



\## Risk Analysis



The Risk Engine assigns heuristic scores based on the type of activity.



Risk levels are categorized as:



\- Low

\- Medium

\- High

\- Critical



These scores are rule-based indicators for project analysis. They are not official CVSS scores or verified probabilities of compromise.



\## Defensive Recommendation Engine



The recommendation engine evaluates observed activities and recurring patterns to produce suggested defensive actions.



Examples include:



\- Reviewing repeated failed authentication attempts.

\- Monitoring suspicious command activity.

\- Investigating unusual session behavior.

\- Applying appropriate authentication protections.



The initial system provides recommendations rather than automatically blocking traffic.



\## Testing



The project includes testing for:



\- JSONL parsing

\- Event classification

\- Risk scoring

\- Duplicate event detection

\- Persistent pattern tracking

\- Recommendation generation

\- Cowrie-format event handling



Development test records are simulated and should not be interpreted as evidence of real-world attacks.



\## Current Development Status



Implemented:

\- Python event processing pipeline.

\- Cowrie-format log parsing adapter.

\- Event classification.

\- Heuristic risk scoring.

\- SQLite event storage.

\- Duplicate event detection.

\- Persistent attack pattern tracking.

\- Rule-based defensive recommendations.

\- Flask monitoring dashboard.



Planned improvements:

\- Deployment and testing with a genuine Cowrie honeypot.

\- Expanded Cowrie event coverage.

\- Improved dashboard reporting.

\- Additional attack pattern analysis.

\- Further testing in an isolated security lab.



\## Security Considerations



This project is intended for educational and authorized cybersecurity research.



\- Use an isolated testing environment.

\- Do not expose an experimental honeypot directly to the public internet without appropriate security controls.

\- Do not use real passwords or sensitive personal information in test records.

\- Protect collected logs and database files.

\- Keep simulated and genuine honeypot data clearly distinguished.



\## Project Objective



The objective is to develop a lightweight and explainable honeypot monitoring system that helps identify suspicious activities, recognize recurring attack patterns, and provide useful defensive recommendations.



\---



\*\*Developed as a Final Year Project (FYP) in BS Cyber Security.\*\*



\*\*Repository:\*\* https://github.com/Ak9-crypto/Intelligent-Honeypot

