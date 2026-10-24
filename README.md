# MVWA — M14r41 Vulnerable Web Application v2.0

An intentionally vulnerable web application for security testing and education. Built with Flask, designed to look like a real professional web application while containing hidden vulnerabilities across all major OWASP categories.

Created by **[m14r41](https://github.com/m14r41)**

---

## Features

- **Professional UI** — Looks like a real web application, no obvious vulnerability hints
- **20+ Vulnerability Categories** — Full OWASP Top 10 coverage and beyond
- **Multiple User Roles** — Admin, user, manager, guest accounts
- **Database Reset** — One-click reset to default state
- **Scanner Compatible** — Designed to work with [VulnScanner](https://github.com/m14r41/VulnScanner) and other security tools

## Vulnerability Categories

| Category | Location |
|----------|----------|
| **SQL Injection** | Login, Search, Member Lookup |
| **Cross-Site Scripting (XSS)** | Stored (Community posts), Reflected (Search) |
| **Cross-Site Request Forgery** | Profile update, Settings |
| **Insecure Direct Object Reference** | User profiles (`/user/<id>`), Messages |
| **Server-Side Request Forgery** | Network tools, URL fetch |
| **XML External Entity (XXE)** | Data import endpoint |
| **Server-Side Template Injection** | Calculator, Notebook |
| **Command Injection** | Network tools (ping, nslookup) |
| **Broken Access Control** | Admin panel, User data access |
| **File Upload** | Document upload (unrestricted types) |
| **Path Traversal** | Document viewer |
| **Broken Authentication** | Weak passwords, No rate limiting |
| **Security Misconfiguration** | Debug info, Verbose errors |
| **Sensitive Data Exposure** | API keys in responses, User data |
| **JWT Vulnerabilities** | Weak secret, Algorithm confusion |
| **Insecure Deserialization** | Config import |
| **Mass Assignment** | Profile update with role escalation |
| **Open Redirect** | Redirect parameter |
| **CORS Misconfiguration** | Wildcard origin |
| **Host Header Injection** | Password reset |

---

## Requirements

- **Python** 3.12+
- **Flask** 3.0+

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/m14r41/MVWA.git
cd MVWA
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Run

```bash
python app.py
```

The application starts on **http://127.0.0.1:5000**

---

## Default Credentials

| Username | Password | Role |
|----------|----------|------|
| admin | admin123 | Admin |
| sarah | sarah@2024 | User |
| guest | guest | User |
| manager | manage456 | Manager |
| john | john2024 | User |

---

## Usage

### Navigation

| Page | Path | Vulnerabilities |
|------|------|-----------------|
| Dashboard | `/dashboard` | Session-based access |
| Search | `/search` | SQL Injection, Reflected XSS |
| Members | `/members` | SQL Injection, IDOR |
| Community | `/community` | Stored XSS, CSRF |
| Notebook | `/notes` | SSTI |
| Inbox | `/messages` | IDOR, Broken Access Control |
| Network Tools | `/tools` | Command Injection, SSRF |
| Documents | `/documents` | Path Traversal, File Upload |
| Calculator | `/calc` | SSTI |
| Admin Panel | `/admin` | Broken Access Control |
| API | `/api/users`, `/api/config` | Mass Assignment, Info Disclosure |

### Reset Database

Visit **http://127.0.0.1:5000/admin/reset** or click the "Reset Data" link in the footer to restore all data to defaults.

### About Page

Visit **http://127.0.0.1:5000/about** for project information and m14r41 branding.

---

## Use with VulnScanner

MVWA is designed as a training target for [VulnScanner](https://github.com/m14r41/VulnScanner):

1. Start MVWA: `python app.py`
2. Start VulnScanner: `python main.py` (from VulnScanner repo)
3. Enter `http://127.0.0.1:5000` as the target
4. Use Login Recorder or enter credentials: `admin` / `admin123`
5. Run scan — VulnScanner detects 100+ findings across all categories

---

## Disclaimer

**WARNING:** This application is intentionally vulnerable. Do NOT deploy it on a public-facing server or production environment. It is designed exclusively for:

- Security testing and training
- Learning about web vulnerabilities
- Testing security scanning tools
- CTF challenges and security education

The authors are not responsible for any misuse or damage caused by this application.

---

## License

Private repository. All rights reserved.

## Author

**m14r41** — [GitHub](https://github.com/m14r41)
