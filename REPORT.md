# Smart Campus & Lab Resource Issue Tracker
**Rathinam Technical Campus (RTC)**

---

## 1. What We Built
The **Smart Campus & Lab Resource Issue Tracker** is a production-grade, full-stack web application designed for Rathinam Technical Campus to solve hardware defects, lab equipment failures, network drops, and facility bottlenecks. Built with zero frontend build tools and minimal backend dependencies, it provides a seamless single-page experience (SPA) for campus students, faculty, lab technicians, and administrative officers.

Key highlights:
- **Instant deployment**: Runs directly with Python Flask + SQLite, auto-creating schemas and pre-populating campus demo data on first launch.
- **Strict Server-Side Validation**: State machine rules, permission barriers, race-condition safety, and magic-byte photo inspection are strictly enforced in Python, not merely on the client.
- **Unique Hackathon Features**:
  1. **Structured Cascading Location**: Block &rarr; Lab/Room &rarr; Device Asset Dropdowns prevent erroneous free-text reporting.
  2. **Role-Gated Technician Profile Card**: Visible to reporters only once a technician is assigned (includes contact phone, shift, specialization, and availability badge).
  3. **Plain-Language Resolution & Colored Safety Badges**: Translates complex technical fixes into clear, student-friendly instructions with instant green/amber/red safety indicators.
  4. **Device Defect History & Chronic Asset Flagging**: Automatically calculates previous defect frequency for each device and flags repeat problem devices (&ge; 3 incidents) on the admin dashboard.
  5. **Urgent Impact Filtering**: Automatically highlights tickets impacting classes and examinations for immediate administrative escalation.
  6. **Parcel-Style Visual Pipeline**: 4-step progress bar (Reported &rarr; Assigned &rarr; Fixing &rarr; Resolved) with milestone timestamps.
  7. **Live Duplicate Warning & 409 Guard**: Proactively queries open tickets at the selected location in real-time, preventing redundant tickets while offering an override option.
  8. **Real-time Admin Analytics**: Live heatmap bars by block, breakdown by category and priority, technician workload balancing, and average resolution time metrics.
  9. **Quality of Life**: Light/Dark mode toggle, search and multi-criteria filtering, toast notifications, skeleton loaders, and 10-second auto-refresh.

---

## 2. Roles and Permissions Matrix

The system implements Role-Based Access Control (RBAC) via cryptographically signed HMAC-SHA256 bearer tokens.

| Role | Demo Credentials | Data Scope | Allowed Operations | Forbidden Operations |
|---|---|---|---|---|
| **Reporter (Student / Faculty)** | `student@rtc.edu` / `stud123`<br>`staff@rtc.edu` / `staff123` | **Own tickets only** | &bull; Create ticket<br>&bull; Attach photo<br>&bull; Reopen resolved ticket (`Resolved` &rarr; `Open`) | &bull; Assign technician (403)<br>&bull; Access other reporters' tickets (403)<br>&bull; Change status to `In Progress` or `Resolved` (403)<br>&bull; View admin metrics (403) |
| **Technician** | `tech1@rtc.edu` / `tech123`<br>`tech2@rtc.edu` / `tech123` | **Assigned tickets only** | &bull; Start work (`Assigned` &rarr; `In Progress`)<br>&bull; Resolve ticket (`In Progress` &rarr; `Resolved`) with mandatory notes & safety badge | &bull; Self-assign tickets (403)<br>&bull; Resolve open tickets directly (400)<br>&bull; Access unassigned tickets (403)<br>&bull; Reopen tickets (403) |
| **Admin** | `admin@rtc.edu` / `admin123` | **All campus tickets & metrics** | &bull; Assign open tickets to technicians<br>&bull; Return tickets to open queue (`Assigned`/`In Progress` &rarr; `Open`)<br>&bull; Start work on tickets<br>&bull; Access analytics dashboard & metrics<br>&bull; View technician workload roster | &bull; Cannot resolve without technician role |

---

## 3. SQLite Data Model

The schema uses SQLite with foreign keys and WAL mode for concurrent read/write performance.

```sql
users(
    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('reporter', 'technician', 'admin')),
    department TEXT,
    phone TEXT,
    specialization TEXT,
    shift TEXT,
    availability TEXT DEFAULT 'Available'
);

tickets(
    ticket_id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    category TEXT NOT NULL,
    priority TEXT NOT NULL,
    block TEXT NOT NULL,
    lab TEXT NOT NULL,
    device TEXT,
    location TEXT,
    department TEXT,
    impact TEXT,
    reporter_id INTEGER NOT NULL,
    technician_id INTEGER,
    status TEXT NOT NULL DEFAULT 'Open',
    safety TEXT,
    usable TEXT,
    explanation TEXT,
    eta TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (reporter_id) REFERENCES users(user_id),
    FOREIGN KEY (technician_id) REFERENCES users(user_id)
);

history(
    history_id INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id INTEGER NOT NULL,
    changed_by INTEGER NOT NULL,
    old_status TEXT,
    new_status TEXT NOT NULL,
    note TEXT,
    changed_at TEXT NOT NULL,
    FOREIGN KEY (ticket_id) REFERENCES tickets(ticket_id),
    FOREIGN KEY (changed_by) REFERENCES users(user_id)
);

resolutions(
    resolution_id INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id INTEGER NOT NULL UNIQUE,
    technician_id INTEGER NOT NULL,
    resolution_note TEXT NOT NULL,
    resolved_at TEXT NOT NULL,
    FOREIGN KEY (ticket_id) REFERENCES tickets(ticket_id),
    FOREIGN KEY (technician_id) REFERENCES users(user_id)
);

attachments(
    attachment_id INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id INTEGER NOT NULL,
    file_name TEXT NOT NULL,
    file_type TEXT NOT NULL,
    file_path TEXT NOT NULL,
    uploaded_at TEXT NOT NULL,
    FOREIGN KEY (ticket_id) REFERENCES tickets(ticket_id)
);
```

*Note: Ticket display ID format is `TKT-<200 + ticket_id>` (e.g. `ticket_id = 1` renders as `TKT-201`).*

---

## 4. Ticket Lifecycle Workflow & Business Rules

```mermaid
stateDiagram-v2
    [*] --> Open: Reporter creates ticket (Title, Desc, Cat, Priority, Block, Lab)
    Open --> Assigned: Admin assigns to Technician (Atomic UPDATE WHERE status='Open')
    Assigned --> In_Progress: Assigned Tech starts investigation (or Admin)
    In_Progress --> Resolved: Assigned Tech resolves (Mandatory Note, Safety Badge, Plain Explanation)
    Assigned --> Open: Admin returns to Open (Reason required)
    In_Progress --> Open: Admin returns to Open (Reason required)
    Resolved --> Open: Original Reporter reopens ("Issue still persists")
```

### Server-Enforced Safeguards:
1. **Atomic Concurrency Protection**:
   Assignments use a conditional query:
   ```sql
   UPDATE tickets SET technician_id = ?, status = 'Assigned', updated_at = ?
   WHERE ticket_id = ? AND status = 'Open';
   ```
   If two administrators attempt to assign the same ticket simultaneously, exactly one succeeds (HTTP 200) while the second receives HTTP 409 Conflict.
2. **Atomic History Logging**: Ticket state mutations and audit log insertions occur within a single database transaction (`db.commit()` on both or rollback).
3. **Invalid Transitions Blocked**: Direct jumps (e.g. `Open` &rarr; `Resolved`) or resolving without a technical note fail with HTTP 400.
4. **Binary Magic Signature Inspection**: File uploads are verified via leading bytes (`\xff\xd8\xff` for JPEG, `\x89PNG\r\n\x1a\n` for PNG), file extension, and strict 2 MB size caps.

---

## 5. Dashboard Metrics Formulas

All metrics served at `GET /dashboard/metrics` adhere to deterministic definitions:

1. **Active / Open Count (`open_count`)**:
   $$\text{open\_count} = \sum [ \text{status} \neq \text{'Resolved'} ]$$
   Calculated across all tickets in the system.

2. **Unassigned Queue Count (`unassigned_count`)**:
   $$\text{unassigned\_count} = \sum [ \text{status} = \text{'Open'} \land \text{technician\_id IS NULL} ]$$

3. **Average Resolution Duration (`avg_resolution_hours`)**:
   $$\text{avg\_resolution\_hours} = \frac{1}{N} \sum_{i=1}^{N} \left( \frac{\text{timestamp}(\text{resolved\_at}_i) - \text{timestamp}(\text{created\_at}_i)}{3600} \right)$$
   Evaluated strictly over resolved tickets with a valid resolution record.

4. **Campus Block Distribution (Heatmap)**:
   Aggregates total tickets, active tickets, and critical priority tickets grouped by `block`.

5. **Repeat Problem Devices (`chronic_devices`)**:
   $$\text{device\_count} \ge 3$$
   Filters assets with 3 or more logged tickets to highlight recurring hardware failures.

---

## 6. Architecture Decisions & Rejected Alternatives

1. **Single-file Embedded SPA vs. React/Vite/Webpack**:
   - *Decision*: Plain semantic HTML5, modern CSS custom properties (variables), and vanilla ES6+ served directly by Flask.
   - *Rejected Alternative*: React/Vue with node build tools.
   - *Reason*: Avoids build errors, node version mismatches, and npm installation delays during hackathon judging. Zero compilation steps needed.
2. **Stateless HMAC-SHA256 Token vs. Heavyweight PyJWT**:
   - *Decision*: Native Python `hmac` + `hashlib` URL-safe base64 tokens.
   - *Rejected Alternative*: External `PyJWT` or `flask-jwt-extended` libraries.
   - *Reason*: Kept `requirements.txt` minimal (only `Flask>=3.0.0`), preventing dependency conflicts on diverse judge machines.
3. **Optimistic Locking via Conditional UPDATE vs. SQLite Lock PRAGMA**:
   - *Decision*: Conditional `WHERE status = 'Open'` returning `rowcount`.
   - *Rejected Alternative*: Table-level exclusive locking.
   - *Reason*: Allows high concurrent read throughput across reporters while guaranteeing assignment exclusivity.

---

## 7. Test Results (tests.py)

Executed against a clean, temporary SQLite database instance:

```text
====================================================================================
  RATHINAM TECHNICAL CAMPUS - SMART CAMPUS ISSUE TRACKER TEST SUITE
====================================================================================
Test ID  | Description                                              | Status    
------------------------------------------------------------------------------------
T1       | T1: Valid ticket creation with full metadata             | PASSED    
T2       | T2: Missing required fields validation (400)             | PASSED    
T3       | T3: Invalid category rejected (400)                      | PASSED    
T4       | T4: Bad photo type/magic byte signature rejection (400)  | PASSED    
T5       | T5: Duplicate check warning & 409 guard                  | PASSED    
T6       | T6: Reporter calling assign -> 403 Forbidden             | PASSED    
T7       | T7: Valid ticket assignment by admin (200)               | PASSED    
T8       | T8: Assign to non-technician rejected (400)              | PASSED    
T9       | T9: Pipeline Assigned -> In Progress (200)               | PASSED    
T10      | T10: Open -> Resolved directly rejected (400)            | PASSED    
T11      | T11: Resolve without note rejected (400)                 | PASSED    
T12      | T12: Admin dashboard metrics calculation                 | PASSED    
T13      | T13: Unknown ticket ID returns 404 Not Found             | PASSED    
T14      | T14: Concurrent double-assign atomic race condition (200 vs 409) | PASSED    
====================================================================================
 Summary: 14/14 tests passed successfully.
```

---

## 8. Team Work & Contributions
- **Backend Architecture & APIs**: REST endpoints, SQLite transactions, conditional assign concurrency, and image magic bytes validator.
- **Frontend & UX**: Glassmorphism dashboard, dark/light theme engine, parcel tracking pipeline, and live duplicate detection.
- **Quality Assurance & Documentation**: 14-point test suite in `tests.py` and comprehensive documentation.

---

## 9. Limitations and Next Steps
- **Push Notifications**: Replace the current 10-second polling interval with WebSockets or Server-Sent Events (SSE).
- **Barcode / QR Scanning**: Integrate camera QR-code scanning on lab doors and PC cases to auto-populate the block, lab, and device dropdowns.
- **Inventory Integration**: Link resolution notes to an ERP spare parts inventory to track capacitor/RAM replacements automatically.

---

## 10. How to Run

### Step 1: Install Dependencies
```bash
pip install -r requirements.txt
```

### Step 2: Start Application
```bash
python app.py
```
Open **[http://127.0.0.1:5001](http://127.0.0.1:5001)** in any modern web browser.

### Step 3: Run the Test Suite
```bash
python tests.py
```

### Pre-Configured Demo Credentials:
- **Student Reporter**: `student@rtc.edu` / `stud123`
- **Faculty Reporter**: `staff@rtc.edu` / `staff123`
- **Technician 1 (Hardware/Network)**: `tech1@rtc.edu` / `tech123`
- **Technician 2 (Electrical/Facility)**: `tech2@rtc.edu` / `tech123`
- **Campus Admin**: `admin@rtc.edu` / `admin123`

*(Note: One-click demo login buttons are also provided directly on the sign-in screen.)*
