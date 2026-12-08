# 👥 Employee Management System (EMS)

> A modern, secure and AI-assisted **Human Resource Management Platform** built with **Java 25**, **Spring Boot 4.2.x** and **Angular 22**.
> Hire, onboard, track, pay, develop and retain your people, all in one place. 🚀

👨‍💻 **Created and authored by [Asoh Yannick](#-author)**, Full Stack Java Developer (Spring Boot, Angular & Flutter).

![Java](https://img.shields.io/badge/Java-25-orange?logo=openjdk&logoColor=white)
![Spring Boot](https://img.shields.io/badge/Spring%20Boot-4.2.x-6DB33F?logo=springboot&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16+-336791?logo=postgresql&logoColor=white)
![Redis](https://img.shields.io/badge/Redis-Cache-DC382D?logo=redis&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?logo=docker&logoColor=white)
![Angular](https://img.shields.io/badge/Angular-22-DD0031?logo=angular&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-blue)

---

## 📑 Table of Contents

1. [📖 Overview](#-overview)
2. [🎯 Business Requirements](#-business-requirements)
3. [🧰 Tech Stack](#-tech-stack)
4. [🏗️ Architecture](#️-architecture)
5. [📂 Project Structure](#-project-structure)
6. [⚙️ Getting Started](#️-getting-started)
7. [🔧 Configuration](#-configuration)
8. [🗄️ Database Migrations (Flyway)](#️-database-migrations-flyway)
9. [🔐 Security & Data Privacy](#-security--data-privacy)
10. [🤖 AI Features (Spring AI)](#-ai-features-spring-ai)
11. [📚 API Documentation](#-api-documentation)
12. [🧪 Testing](#-testing)
13. [🐳 Docker](#-docker)
14. [🤝 Developer Onboarding & Contribution Guide](#-developer-onboarding--contribution-guide)
15. [🩹 Troubleshooting](#-troubleshooting)
16. [🗺️ Roadmap](#️-roadmap)
17. [👨‍💻 Author](#-author)
18. [📄 License](#-license)

---

## 📖 Overview

EMS centralises everything an organisation needs to manage its workforce: employee records, organisation structure, attendance, leave, payroll, performance, recruitment and documents. It replaces spreadsheets and paper forms with a single, auditable and secure platform.

| Actor | 🎭 What they do |
|---|---|
| 🛡️ **Super Admin** | Configures the whole system, manages companies/branches, roles and settings |
| 🧑‍💼 **HR Manager** | Manages employees, recruitment, leave policies, payroll and reports |
| 👔 **Line Manager** | Approves leave and timesheets, reviews team performance |
| 👤 **Employee** | Views profile and payslips, requests leave, clocks in/out, sets goals |
| 💰 **Finance / Payroll Officer** *(optional)* | Runs payroll and reviews expense claims |

---

## 🎯 Business Requirements

> 📝 This section is the **source of truth** for the product scope. Each module maps to a package/feature in the backend and a feature area in the Angular app. Mark items with ✅ when done. More modules will be added later.

### 🔐 1. Authentication & Authorization
- [ ] Email/password login with **JWT** access + refresh tokens 🔑
- [ ] Optional **Google sign-in** through Firebase Authentication 🔵
- [ ] First-login password change and forgot / reset password flow (email via Resend) 📧
- [ ] **Role-based access control (RBAC)**: `SUPER_ADMIN`, `HR_MANAGER`, `MANAGER`, `EMPLOYEE`, `PAYROLL_OFFICER`
- [ ] Method-level security (`@PreAuthorize`) and data-scope rules (a manager sees **only their team**, an employee sees **only themselves**)
- [ ] Account lock after repeated failed logins, logout and token revocation
- [ ] Optional 2FA (future)

### 👤 2. Employee Records
- [ ] Create, update, search and deactivate employees
- [ ] Personal info: name, date of birth, gender, nationality, contact details, emergency contacts
- [ ] Job info: employee ID, position, department, manager, work location, employment type (full-time, part-time, contract, intern)
- [ ] Profile photo and personal documents (MinIO) 🖼️
- [ ] Employment history, promotions and transfers timeline
- [ ] Bank details and tax information (encrypted at rest) 🔒
- [ ] Bulk import/export of employees (CSV / Excel)

### 🏢 3. Organisation Structure
- [ ] Companies / branches / locations
- [ ] Departments and sub-departments (tree)
- [ ] Job positions, grades and salary bands
- [ ] Reporting lines and interactive **org chart** 🌳
- [ ] Cost centres

### 🧲 4. Recruitment & Onboarding
- [ ] Job openings (draft → open → closed)
- [ ] Candidate applications with CV upload (MinIO) 📄
- [ ] Hiring pipeline: `APPLIED → SCREENING → INTERVIEW → OFFER → HIRED / REJECTED`
- [ ] Interview scheduling and feedback
- [ ] Offer letter generation
- [ ] **Onboarding checklist** (documents, equipment, accounts, training) ✅
- [ ] Convert a hired candidate into an employee record

### ⏱️ 5. Attendance & Time Tracking
- [ ] Clock-in / clock-out with timestamp (and optional location)
- [ ] Shifts and work schedules
- [ ] Late arrival, early leave and absence detection
- [ ] Overtime calculation
- [ ] Timesheets with manager approval
- [ ] Attendance corrections with audit trail

### 🌴 6. Leave Management
- [ ] Leave types (annual, sick, maternity/paternity, unpaid, compassionate…)
- [ ] Leave policies and yearly entitlements, carry-over rules
- [ ] Leave request → manager approval → HR visibility workflow
- [ ] Leave balance tracking in real time
- [ ] Team **leave calendar** 📅 and public holidays
- [ ] Email notifications on request, approval or rejection

### 💰 7. Payroll & Compensation
- [ ] Salary structures: basic pay, allowances, bonuses, deductions
- [ ] Taxes and social contributions (configurable per country)
- [ ] Monthly payroll run with preview, approval and lock
- [ ] Automatic **payslip generation (PDF)** stored in MinIO 🧾
- [ ] Overtime, unpaid leave and loan/advance deductions
- [ ] Payroll history and bank transfer export file
- [ ] Salary revision history

### 🧾 8. Expense Claims & Benefits
- [ ] Employees submit expense claims with receipts
- [ ] Manager/Finance approval workflow
- [ ] Reimbursement tracking
- [ ] Benefits enrolment (health insurance, pension, etc.)

### 📈 9. Performance Management
- [ ] Goals / OKRs per employee and per team 🎯
- [ ] Review cycles (self, manager and peer reviews)
- [ ] Ratings, competencies and comments
- [ ] 1-to-1 meeting notes
- [ ] Performance improvement plans
- [ ] Promotion and increment recommendations

### 🎓 10. Training & Development
- [ ] Training catalogue and sessions
- [ ] Enrolment, attendance and completion tracking
- [ ] Certifications with expiry reminders ⏰
- [ ] Skills matrix per employee

### 💻 11. Asset Management
- [ ] Company assets (laptops, phones, badges, vehicles)
- [ ] Assign / return assets with history
- [ ] Asset checklist during onboarding and offboarding

### 📁 12. Document Management
- [ ] Employee contracts, IDs, certificates and policies (MinIO)
- [ ] Document categories, versioning and expiry dates
- [ ] Secure access with **pre-signed URLs**
- [ ] Digital acknowledgement of company policies ✍️

### 📣 13. Notifications & Communication
- [ ] Transactional emails via **Resend** (welcome, leave decisions, payslip ready, review reminders)
- [ ] In-app notifications
- [ ] Company announcements and news feed
- [ ] Birthday and work-anniversary alerts 🎂

### 🚪 14. Offboarding
- [ ] Resignation / termination workflow
- [ ] Exit checklist (asset return, access revocation, final pay)
- [ ] Exit interview
- [ ] Account deactivation while keeping historical records

### 🤖 15. AI-Powered Features (Spring AI)
- [ ] HR policy assistant chatbot: employees ask questions about leave, benefits and policies 💬
- [ ] CV summarisation and candidate-to-job matching
- [ ] Job description generator ✍️
- [ ] Performance review summary and feedback drafting
- [ ] Attrition and absenteeism insights (future)

### 📊 16. Reporting & Analytics
- [ ] Headcount, turnover and attrition
- [ ] Attendance and leave reports
- [ ] Payroll cost by department
- [ ] Diversity and demographic dashboards
- [ ] Recruitment funnel metrics
- [ ] Export to CSV / Excel / PDF

### 🛠️ 17. System Administration
- [ ] Manage roles, permissions and system settings
- [ ] Configurable work week, holidays, currencies and leave rules
- [ ] **Audit logs** of every sensitive action (who changed what, and when) 📜
- [ ] Data backup and retention policies

### 🧱 18. Non-Functional Requirements
- [ ] **Security**: OWASP Top 10, input validation, rate limiting, CORS, secrets from environment
- [ ] **Privacy**: encryption of sensitive fields, least-privilege access, GDPR-style export/erasure
- [ ] **Performance**: Redis caching, pagination, indexed queries
- [ ] **Reliability**: transactional payroll runs, idempotent operations
- [ ] **Observability**: structured logging, Actuator health and metrics
- [ ] **Quality**: ≥ 80 % unit-test coverage on services
- [ ] **Scalability**: stateless API, horizontally scalable via Docker

### ➕ 19. Future Modules *(to be added)*
- [ ] _Reserved for upcoming business requirements_

---

## 🧰 Tech Stack

| Layer | 🔧 Technology | 🎯 Purpose |
|---|---|---|
| ☕ Language | **Java 25** | Core language |
| 🌱 Framework | **Spring Boot 4.2.x** | Application framework |
| 🛡️ Security | **Spring Security + JWT** | AuthN / AuthZ |
| 🔵 Social login | **Firebase** | Google authentication (optional) |
| 🐘 Database | **PostgreSQL** | Primary datastore |
| 🛫 Migrations | **Flyway** | Versioned schema changes |
| ⚡ Cache | **Redis** | Caching & rate-limit counters |
| 🗂️ Storage | **MinIO** (S3-compatible) | Documents, CVs, payslips, photos |
| 📧 Email | **Resend API** | Transactional email |
| 🤖 AI | **Spring AI** | HR assistant & smart features |
| 📘 API docs | **OpenAPI / Swagger UI** (springdoc) | Interactive documentation |
| ✂️ Boilerplate | **Lombok** | Reduce getters/setters/builders |
| 🧪 Testing | **JUnit 6 + Mockito** | Unit & slice tests |
| 🐳 DevOps | **Docker / Docker Compose** | Local & deployment environments |
| 🅰️ Frontend | **Angular 22** | HR, manager and employee portals |
| 🔨 Build | **Maven** (wrapper included) | Build & dependencies |

---

## 🏗️ Architecture

```
                    ┌─────────────────────────┐
                    │      Angular 22 SPA     │
                    │ (HR / Manager / Employee)│
                    └────────────┬────────────┘
                                 │ HTTPS + JWT
                    ┌────────────▼────────────┐
                    │  Spring Boot 4.2 API    │
                    │ Controller → Service →  │
                    │ Repository  (+ DTO/Mapper)
                    └───┬─────┬─────┬─────┬───┘
        ┌───────────────┘     │     │     └───────────────┐
 ┌──────▼─────┐  ┌────────────▼┐ ┌──▼─────────┐   ┌───────▼────────┐
 │ PostgreSQL │  │    Redis    │ │   MinIO    │   │ External APIs  │
 │  + Flyway  │  │   (cache)   │ │  (files)   │   │ Resend·Firebase│
 └────────────┘  └─────────────┘ └────────────┘   │ ·AI LLM        │
                                                  └────────────────┘
```

**Layered design:** `controller` (HTTP) → `service` (business rules, transactions) → `repository` (Spring Data JPA) → `entity` (database). Data crosses the API boundary only as `dto` objects, converted by `mapper` classes.

---

## 📂 Project Structure

```
employee-management-system/
├── 📁 .mvn/                          # Maven wrapper config
├── 📁 src/
│   ├── 📁 main/
│   │   ├── 📁 java/com/asohComplex/ems/
│   │   │   ├── 📁 config/            # Security, CORS, Redis, MinIO, OpenAPI, AI beans
│   │   │   ├── 📁 constant/          # Enums & constants (roles, leave status, etc.)
│   │   │   ├── 📁 controller/        # REST controllers (thin, no business logic)
│   │   │   ├── 📁 dto/               # Request / response objects
│   │   │   ├── 📁 entity/            # JPA entities
│   │   │   ├── 📁 exception/         # Custom exceptions + global exception handler
│   │   │   ├── 📁 mapper/            # Entity ⇄ DTO mappers
│   │   │   ├── 📁 repository/        # Spring Data JPA repositories
│   │   │   ├── 📁 service/           # Business logic (interfaces + implementations)
│   │   │   ├── 📁 utils/             # Helpers (JWT, date, file, payroll calculators…)
│   │   │   └── 📄 EmsApplication.java
│   │   └── 📁 resources/
│   │       ├── 📁 db/migration/      # Flyway SQL scripts (V1__init.sql, ...)
│   │       ├── 📁 static/
│   │       ├── 📁 templates/         # Email & payslip templates
│   │       ├── 📄 application.yaml           # Shared config
│   │       ├── 📄 application-local.yaml     # Developer machine
│   │       ├── 📄 application-dev.yaml       # Shared dev server
│   │       ├── 📄 application-test.yaml      # Automated tests
│   │       └── 📄 application-prod.yaml      # Production
│   └── 📁 test/                      # JUnit 6 + Mockito tests (mirrors main packages)
├── 📄 pom.xml
├── 📄 mvnw / mvnw.cmd
└── 📄 README.md
```

> 🅰️ The Angular app lives in its **own folder/repository** (for example `ems-ui/`) and talks to this API over REST.
> 📌 Adjust the base package (`com.asohComplex.ems`) and application class name to match your project.

---

## ⚙️ Getting Started

### ✅ Prerequisites

| Tool | Version | Check |
|---|---|---|
| ☕ JDK | **25** | `java -version` |
| 🔨 Maven | 3.9+ (or use `./mvnw`) | `mvn -v` |
| 🐳 Docker & Compose | latest | `docker -v` |
| 🌿 Node.js (frontend) | version required by Angular 22 | `node -v` |
| 🔧 Git | latest | `git --version` |
| 💡 IDE | IntelliJ IDEA (Lombok plugin + annotation processing **enabled**) | |

### 🚀 Quick Start

```bash
# 1️⃣ Clone
git clone <your-repository-url>
cd employee-management-system

# 2️⃣ Start infrastructure (PostgreSQL, Redis, MinIO)
docker compose up -d postgres redis minio

# 3️⃣ Create your local env file
cp .env.example .env        # then fill in the values (see Configuration)

# 4️⃣ Run the API with the "local" profile
./mvnw spring-boot:run -Dspring-boot.run.profiles=local
```

Windows PowerShell:

```powershell
.\mvnw.cmd spring-boot:run "-Dspring-boot.run.profiles=local"
```

The API starts on **http://localhost:8080** 🎉

| 🔗 Service | URL |
|---|---|
| API | http://localhost:8080 |
| Swagger UI | http://localhost:8080/swagger-ui.html |
| OpenAPI JSON | http://localhost:8080/v3/api-docs |
| MinIO Console | http://localhost:9001 |

### 🅰️ Run the Frontend

```bash
cd ems-ui
npm install
ng serve          # http://localhost:4200
```

### ▶️ Running from IntelliJ
1. Open **Run → Edit Configurations → your Spring Boot application**
2. Set **Active profiles** to `local`
3. Load environment variables from your `.env` (EnvFile plugin) or paste them into **Environment variables**

---

## 🔧 Configuration

Configuration is driven by **Spring profiles** and **environment variables**. 🔒 **Never commit secrets.**

### 🌍 Profiles

| Profile | Use |
|---|---|
| `local` | Your laptop with Docker services |
| `dev` | Shared development server |
| `test` | Automated tests |
| `prod` | Production |

> ⚠️ If the app stops with *"Failed to determine a suitable driver class"*, no datasource was configured. Activate a profile (for example `local`) or set the `DB_*` variables below.

### 🔑 Environment Variables

```dotenv
# 🐘 Database
DB_HOST=localhost
DB_PORT=5432
DB_NAME=ems
DB_USER=postgres
DB_PASSWORD=change_me

# ⚡ Redis
REDIS_HOST=localhost
REDIS_PORT=6379
REDIS_PASSWORD=

# 🗂️ MinIO
MINIO_ENDPOINT=http://localhost:9000
MINIO_ACCESS_KEY=minioadmin
MINIO_SECRET_KEY=change_me
MINIO_BUCKET=ems-files

# 🔐 JWT
JWT_SECRET=use_a_long_random_base64_secret
JWT_ACCESS_EXPIRATION_MS=900000
JWT_REFRESH_EXPIRATION_MS=604800000

# 🔒 Field-level encryption key for sensitive data (salary, bank, tax IDs)
DATA_ENCRYPTION_KEY=use_a_32_byte_random_key

# 📧 Resend
RESEND_API_KEY=re_xxx
MAIL_FROM=no-reply@yourdomain.com

# 🔵 Firebase (optional, service account JSON path)
FIREBASE_CREDENTIALS_PATH=./secrets/firebase-service-account.json

# 🤖 Spring AI (example: OpenAI-compatible provider)
SPRING_AI_API_KEY=xxx
```

> 💡 Add `.env` and `secrets/` to `.gitignore`. Commit only `.env.example` with fake values.

---

## 🗄️ Database Migrations (Flyway)

- Scripts live in `src/main/resources/db/migration`
- Naming: `V<version>__<description>.sql` → e.g. `V1__create_employees_table.sql`
- ✅ **Never edit** a migration that has been merged; create a new version instead
- ✅ Hibernate DDL should be `validate` (or `none`), never `update`
- ✅ One logical change per migration; include indexes and constraints

```sql
-- V1__create_employees_table.sql
CREATE TABLE employees (
    id              BIGSERIAL PRIMARY KEY,
    employee_number VARCHAR(30)  NOT NULL UNIQUE,
    first_name      VARCHAR(100) NOT NULL,
    last_name       VARCHAR(100) NOT NULL,
    email           VARCHAR(255) NOT NULL UNIQUE,
    department_id   BIGINT,
    manager_id      BIGINT REFERENCES employees(id),
    status          VARCHAR(30)  NOT NULL DEFAULT 'ACTIVE',
    hire_date       DATE         NOT NULL,
    created_at      TIMESTAMP    NOT NULL DEFAULT NOW()
);
```

---

## 🔐 Security & Data Privacy

HR data is among the most sensitive data in any company. 🛡️ Treat it accordingly.

- 🔑 **JWT**: short-lived access token + refresh token; stateless sessions
- 🛡️ **RBAC + data scoping**: roles enforced with `@PreAuthorize`, plus ownership/team checks in services
- 🔒 **Encryption**: salary, bank and tax identifiers encrypted at rest (field-level)
- 🧂 Passwords hashed with **BCrypt**
- 🌐 CORS restricted to known frontend origins
- ✅ Bean Validation on every request DTO
- 📜 **Audit trail** for every create/update/delete on employee, payroll and leave data
- 🚫 Never log tokens, passwords, salaries or personal identifiers
- 🧯 Rate limiting on login and password-reset endpoints (Redis counters)
- 🗑️ Support data export and erasure requests in line with privacy regulations
- 🔗 Private documents (contracts, payslips) are served via **short-lived pre-signed URLs**

---

## 🤖 AI Features (Spring AI)

- Provider and model are configured through `spring.ai.*` properties and environment variables
- Keep prompts in dedicated classes/resources, not scattered in services
- ⚠️ **Never send salaries, IDs or other sensitive personal data to an external model** unless it is anonymised and approved
- AI suggestions (CV matching, review drafts) are **assistive only**: a human always makes the final HR decision
- Wrap AI calls with timeouts and graceful fallbacks, since AI must never block core HR workflows

---

## 📚 API Documentation

Interactive docs are generated automatically by **springdoc OpenAPI**:

- 🌐 Swagger UI → `http://localhost:8080/swagger-ui.html`
- 📄 OpenAPI spec → `http://localhost:8080/v3/api-docs`

Annotate controllers with `@Tag`, `@Operation` and `@ApiResponse` so every endpoint is documented. Click **Authorize** in Swagger UI and paste your JWT to test protected endpoints. 🔓

---

## 🧪 Testing

```bash
./mvnw test                 # run all unit tests
./mvnw verify               # tests + packaging checks
./mvnw test -Dtest=LeaveServiceTest   # a single class
```

**Guidelines**
- 🧱 Unit-test the **service layer** with **JUnit 6 + Mockito** (`@ExtendWith(MockitoExtension.class)`, `@Mock`, `@InjectMocks`)
- 🧾 Name tests clearly: `shouldRejectLeave_whenBalanceIsInsufficient()`
- 📐 Follow **Arrange → Act → Assert**
- 🧮 Test payroll, tax and leave-balance calculations with many edge cases (part months, unpaid leave, leap years)
- 🚫 No real network calls (Resend, Firebase and AI must be mocked)
- 🎯 Target **≥ 80 %** coverage on services
- 🌐 Use `application-test.yaml` for test configuration

---

## 🐳 Docker

Example `docker-compose.yml` for the local infrastructure:

```yaml
services:
  postgres:
    image: postgres:16
    environment:
      POSTGRES_DB: ems
      POSTGRES_USER: postgres
      POSTGRES_PASSWORD: change_me
    ports: ["5432:5432"]
    volumes: [pgdata:/var/lib/postgresql/data]

  redis:
    image: redis:7
    ports: ["6379:6379"]

  minio:
    image: minio/minio
    command: server /data --console-address ":9001"
    environment:
      MINIO_ROOT_USER: minioadmin
      MINIO_ROOT_PASSWORD: change_me
    ports: ["9000:9000", "9001:9001"]
    volumes: [miniodata:/data]

volumes:
  pgdata:
  miniodata:
```

Build the API image:

```bash
./mvnw clean package -DskipTests
docker build -t ems-api .
```

---

## 🤝 Developer Onboarding & Contribution Guide

Welcome to the team! 🎉 Follow this guide to get productive quickly.

### 🗓️ Your First Day Checklist

- [ ] ☕ Install JDK 25, Docker, Git, IntelliJ IDEA
- [ ] 🔌 Install IntelliJ plugins: **Lombok**, **EnvFile**, **Docker**
- [ ] 🔓 Enable **Annotation Processing** (*Settings → Build → Compiler → Annotation Processors*)
- [ ] 📥 Clone the repository and start Docker services
- [ ] 🔑 Ask a teammate for your `.env` values (Resend key, Firebase service account, AI key…)
- [ ] ▶️ Run the app with the `local` profile and open Swagger UI
- [ ] 🧪 Run `./mvnw test` and make sure everything is green
- [ ] 📖 Read the [Business Requirements](#-business-requirements) and this guide
- [ ] 🐞 Pick a ticket labelled `good first issue`

### 🌿 Branching Strategy

| Branch | Purpose |
|---|---|
| `main` | Production-ready code 🚦 |
| `develop` | Integration branch |
| `feature/<ticket>-short-name` | New features, e.g. `feature/EMS-21-leave-approval` |
| `bugfix/<ticket>-short-name` | Bug fixes |
| `hotfix/<ticket>-short-name` | Urgent production fixes |

### 💬 Commit Convention ([Conventional Commits](https://www.conventionalcommits.org))

```
feat(leave): add manager approval workflow
fix(auth): refresh token not rotated on login
docs(readme): update setup guide
test(payroll): cover overtime and unpaid leave deductions
refactor(employee): extract org-chart builder
chore(deps): bump springdoc version
```

### 🔄 Contribution Workflow

1. 🍴 Create a branch from `develop`
2. 💻 Implement the change, following the standards below
3. 🧪 Add or update **unit tests**
4. 🗄️ Add a **new Flyway migration** if the schema changes
5. 📚 Update Swagger annotations and this README if behaviour changes
6. ✅ Run `./mvnw clean verify` locally
7. 📤 Push and open a **Pull Request** into `develop`
8. 👀 Get at least **1–2 approvals**, resolve comments
9. 🔀 Squash-merge once CI is green

### 🧑‍💻 Coding Standards

- 🧱 **Layering**: controllers stay thin; business logic belongs in `service`; no repositories in controllers
- 📦 **Never expose entities** in API responses; always use DTOs
- ✂️ Use Lombok (`@Getter`, `@Builder`, `@RequiredArgsConstructor`); avoid `@Data` on JPA entities
- 💉 Prefer **constructor injection**, never field `@Autowired`
- 🚨 Throw **custom exceptions** handled by the global `@RestControllerAdvice`
- ✅ Validate input with `@Valid` and Bean Validation annotations
- 🔄 Use `@Transactional` on service methods that modify data
- 🧮 Use `BigDecimal` for salary and money, never `double`
- 🌍 Store timestamps in UTC and dates (hire date, birthday) as `LocalDate`
- 🔎 Check **who is asking** in every service method that returns employee data (data scoping)
- 🏷️ Naming: classes `PascalCase`, methods/variables `camelCase`, constants `UPPER_SNAKE_CASE`, tables `snake_case`
- 📝 Keep methods small; comment the *why*, not the *what*
- 🔒 Never hard-code secrets or commit credentials

### 🌐 API Conventions

- Base path: `/api/v1/...`
- Nouns, plural resources: `/api/v1/employees`, `/api/v1/leave-requests/{id}`
- Correct HTTP verbs and status codes (`201` on create, `204` on delete, `404`, `409`, `422`)
- Paginate lists: `?page=0&size=20&sort=createdAt,desc`
- Consistent error body:

```json
{
  "timestamp": "2026-12-08T17:00:00Z",
  "status": 404,
  "error": "Not Found",
  "message": "Employee with id 42 not found",
  "path": "/api/v1/employees/42"
}
```

### ⚡ Caching Rules (Redis)

- Cache **read-heavy, rarely changing** data (departments, positions, leave types, holidays)
- Always set a **TTL**
- **Evict** the cache when the underlying data changes (`@CacheEvict` / `@CachePut`)
- Never cache salary or personal data without a user-scoped key

### 🗂️ File Upload Rules (MinIO)

- Validate content type and size before upload
- Store files under structured keys: `employees/{employeeId}/contracts/{uuid}.pdf`
- Save only the object key in the database
- Serve private documents through **pre-signed URLs** with short expiry

### ✅ Pull Request Checklist

- [ ] The code compiles and `./mvnw clean verify` passes
- [ ] Unit tests added or updated
- [ ] No secrets, debug prints or commented-out code
- [ ] Flyway migration added (if the schema changed)
- [ ] Swagger documentation updated
- [ ] Access rules (roles and data scope) reviewed for new endpoints
- [ ] README or docs updated (if needed)
- [ ] PR description explains **what** and **why**, with linked ticket

### 🏁 Definition of Done

A task is done when it is **implemented**, **tested**, **documented**, **reviewed**, **merged**, and the acceptance criteria in its ticket are met. ✅

### 🆘 Getting Help

- 💬 Ask in the team chat channel before being blocked for more than 30 minutes
- 🐞 Report bugs with: steps to reproduce, expected vs actual result, logs
- 🔐 Report security issues **privately** to the maintainers, not in public issues

---

## 🩹 Troubleshooting

| ❗ Problem | 💡 Fix |
|---|---|
| `Failed to configure a DataSource` / app exits with code 1 | No active profile or missing DB variables. Run with `-Dspring-boot.run.profiles=local` and check `DB_*` values |
| Maven cannot resolve dependencies / HTTP 500 from a corporate Nexus | Build with a Central-only settings file: `mvn -s %USERPROFILE%\.m2\settings-central.xml clean install -U` |
| `[WARNING] ... failed to transfer ... HTTP Status: 401` for Flyway/GitHub/Red Gate feeds | Harmless; Maven falls back to Maven Central |
| Lombok getters/builders not found | Install the Lombok plugin and enable annotation processing |
| Flyway checksum mismatch | A merged migration was edited. Restore it and add a new migration instead |
| Port 5432/6379/9000 already in use | Stop the conflicting service or change the mapped port in `docker-compose.yml` |
| 403 when pushing to GitHub | Git is using another cached account. Clear the credential in Windows Credential Manager and sign in with the right one |
| 401 on Swagger requests | Click **Authorize** and paste a valid JWT |

---

## 🗺️ Roadmap

- [ ] 🧱 Foundation: security, users, roles, global error handling, audit logs
- [ ] 👤 Employee records and organisation structure
- [ ] ⏱️ Attendance and 🌴 leave management
- [ ] 💰 Payroll and payslips
- [ ] 🧲 Recruitment and onboarding
- [ ] 📈 Performance and 🎓 training
- [ ] 🤖 AI HR assistant
- [ ] 📊 Analytics & reporting
- [ ] 🚢 CI/CD pipeline & production deployment
- [ ] ➕ _More business requirements to be added_

---

## 👨‍💻 Author

**Asoh Yannick**: Full Stack Java Developer (Spring Boot, Angular and Flutter), creator and author of this project. 🌟

| 🔗 | Details |
|---|---|
| 🧑‍💻 Role | Creator, author & lead developer |
| 🛠️ Expertise | Spring Boot · Angular · Flutter |
| 🐙 GitHub | `https://github.com/asohyannick/` |
| 💼 LinkedIn | `https://linkedin.com/in/asohyannickk/` |
| 📧 Contact | `<your-email>` |

> 🙌 Contributions are welcome. Follow the [contribution guide](#-developer-onboarding--contribution-guide) to join the project.

---

## 📄 License

Distributed under the **MIT License**. See `LICENSE` for details.

---

<p align="center">Built with ❤️ by <strong>Asoh Yannick</strong> using Spring Boot & Angular · Happy coding! 🚀</p>