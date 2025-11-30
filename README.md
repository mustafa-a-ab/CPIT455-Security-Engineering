## 📌 Tawakkalna Security Analyzer (Demo)

### Overview
This project demonstrates a simplified **login-risk detection engine** designed as part of a security assessment for the Saudi national platform **Tawakkalna** (توكلنا).  
It analyzes login events and flags **high-risk sessions** that could represent account takeover attempts or suspicious user behavior.

The script applies multiple security rules:
- 🔹 New login **country/region**
- 🔹 New/unrecognized **device fingerprint**
- 🔹 **Unusual login time** (e.g., 2–5 AM)
- 🔹 **Failed login** attempts

Events that exceed a configurable **risk threshold** are logged for **SOC investigation** or **step-up authentication** (e.g., biometrics, Nafath push approval).

---

### 🎯 Educational Purpose
This tool supports the **EMAM framework** project for **CPIT-455 – Security Engineering**:  
- **افهم** threats → account takeovers  
- **مارس** analysis → misuse cases  
- **اتقن** secure logic in code  
- **ميز** improve detection & incident response

While simplified, it reflects **real authentication-security workflows** used in national services.

---

### 🧠 How It Works

1. Loads historical/synthetic login data  
2. Builds a **behavioral profile**  
3. Computes a **risk score** per login  
4. Prints only **risky events**

Risk scoring example:
| Behavior | Score |
|---------|:----:|
| New country | +3 |
| New device | +2 |
| Unusual hour | +1 |
| Failed login | +1 |

Risky events ≥ **threshold (3)** trigger alerts.

---

### 🚀 Run the Demo

#### Requirements
- Python **3.8+**
- No external packages required

#### Run
```bash
python3 tawakkalna_security_analyzer.py
