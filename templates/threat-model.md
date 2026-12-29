# Security design and threat model: <project name>

Keep this to one or two pages. Update it when a trust boundary changes (new external API, role, upload,
payment, webhook, LLM tool). Owner: <name>. Last reviewed: <date>.

## 1. What are we building?

- **Purpose:** <one sentence>
- **Platforms:** <web (framework) / Flutter Android + iOS / API / admin panel>
- **Backend and data stores:** <API framework, Firebase / Supabase / Postgres, object storage, queues>
- **Third parties:** <payments, email/SMS, analytics, LLM provider, auth provider>
- **Security target:** ASVS level <1/2/3>; MASVS <L1 / L2 / L2+R> for mobile
- **Data classification:** <public / internal / personal data (PII) / payment / health / secrets>

### Data flow and trust boundaries

```text
[Mobile app / Browser] --HTTPS--> [API / Edge functions] --> [Database]
      (untrusted)        ^ boundary 1        |  ^ boundary 2
                                             +--> [Third-party APIs / LLM]   ^ boundary 3
[Admin panel] --SSO--> [Admin API]           ^ boundary 4
```

### Roles

| Role | Can do | Must never do |
|:---|:---|:---|
| Anonymous | <sign up, read public content> | <read any user data> |
| User | <CRUD own records> | <read or change other users' / tenants' records, change own role> |
| Admin | <manage users> | <act without audit log> |

## 2. What can go wrong? (STRIDE per boundary)

| # | Boundary / component | Threat (STRIDE) | Example | Impact |
|:--|:---|:---|:---|:---|
| T1 | API | Elevation of privilege | User changes `ownerId` / `role` in a request body | Account takeover |
| T2 | API | Information disclosure | IDOR: `GET /orders/{id}` without owner check | Data breach |
| T3 | Client | Information disclosure | Secret key shipped in the app / bundle | Abuse, cost |
| T4 | Auth | Spoofing | Credential stuffing on login, OTP brute force | Account takeover |
| T5 | LLM feature | Tampering | Prompt injection makes the model call a tool for another user | Data leak |
| T6 | CI/CD | Tampering | Malicious dependency or compromised action | Supply chain compromise |

## 3. What will we do about it?

| Threat | Control | Where enforced | Test |
|:---|:---|:---|:---|
| T1 | Server-side allow-list of writable fields; rules block protected fields | API / Firestore rules | Negative test |
| T2 | Owner check in every query by id | Data access layer | Two-account test |
| T3 | Secrets only on server; client calls backend | Architecture | Scanner + bundle check |
| T4 | Rate limit, MFA, generic errors | Auth provider / API | Load test on login |
| T5 | Tools run with the end user's permissions; confirmation for side effects | LLM tool layer | Injection test cases |
| T6 | Lockfiles, Dependabot, pinned actions, CI scans | CI | Security workflow |

## 4. Did we do a good job?

- [ ] Every threat above has a control and a test, or an accepted risk with an owner and a date.
- [ ] Security CI gate is green on `main`.
- [ ] Last full audit (`Audit this project`): <date, link to SECURITY-AUDIT.md>.

## Secrets inventory and rotation

| Secret | Where stored | Used by | How to rotate |
|:---|:---|:---|:---|
| <DB password> | <secret manager> | <API> | <steps> |
