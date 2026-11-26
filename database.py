import os
import sqlite3
import hashlib
import hmac
import json
import time
import base64
from datetime import datetime, timezone

SECRET_KEY = os.environ.get("SECRET_KEY", "rathinam-smart-campus-secret-key-2026")
DB_PATH = os.environ.get("DB_PATH", os.path.join(os.path.dirname(__file__), "campus_tracker.db"))
UPLOAD_DIR = os.environ.get("UPLOAD_DIR", os.path.join(os.path.dirname(__file__), "uploads"))

# Location hierarchy
CAMPUS_LOCATIONS = {
    "A Block": {
        "Computer Lab 1": ["PC-A1-01", "PC-A1-02", "PC-A1-03", "PRINTER-A1", "PROJECTOR-A1", "ROUTER-A1"],
        "Computer Lab 2": ["PC-A2-01", "PC-A2-02", "PC-A2-03", "PC-A2-04", "SWITCH-A2"],
        "IoT & Embedded Lab": ["DEV-IOT-01", "DEV-IOT-02", "ROUTER-IOT", "OSCILLOSCOPE-01"]
    },
    "B Block": {
        "Robotics Lab": ["ROBOT-ARM-01", "WORKSTATION-B1", "3D-PRINTER-01", "POWER-SUPPLY-01"],
        "CAD/CAM Lab": ["WORKSTATION-CAD-01", "WORKSTATION-CAD-02", "PLOTTER-01"],
        "Server Room": ["RACK-SRV-01", "CORE-SWITCH-01", "UPS-10KVA-01", "AC-UNIT-SRV"]
    },
    "C Block": {
        "Electronics Lab": ["SIGNAL-GEN-01", "MULTIMETER-C1", "BENCH-PWR-01"],
        "Physics Lab": ["OPTICAL-BENCH-01", "MICROSCOPE-DIGI-01"],
        "Seminar Hall": ["AUDIO-SYS-01", "PROJ-MAIN-C", "PODIUM-MIC-01"]
    },
    "Admin Block": {
        "Dean Office": ["PC-DEAN-01", "PRINTER-DEAN"],
        "Examination Cell": ["SERVER-EXAM-01", "HIGH-SPD-PRINT-01", "CCTV-NVR-01"],
        "Central Library": ["KIOSK-LIB-01", "KIOSK-LIB-02", "WIFI-AP-LIB"]
    }
}

CATEGORIES = ["Hardware", "Software", "Network", "Facility"]
PRIORITIES = ["Low", "Medium", "High", "Critical"]
IMPACTS = ["1 person", "A class", "An exam / event"]
STATUSES = ["Open", "Assigned", "In Progress", "Resolved"]
SAFETY_OPTIONS = ["Safe to use", "Use with caution", "Do not use"]
USABLE_OPTIONS = ["Yes", "No"]

def get_db(db_path=None):
    path = db_path or DB_PATH
    conn = sqlite3.connect(path, timeout=10.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn

def hash_password(password: str) -> str:
    salt = "rtc_salt_2026_"
    return hashlib.sha256((salt + password).encode("utf-8")).hexdigest()

def generate_token(user_id: int, role: str, email: str) -> str:
    payload = {
        "user_id": user_id,
        "role": role,
        "email": email,
        "exp": int(time.time()) + 86400 * 7  # 7 days
    }
    dumped = json.dumps(payload, separators=(',', ':')).encode("utf-8")
    sig = hmac.new(SECRET_KEY.encode("utf-8"), dumped, hashlib.sha256).hexdigest()
    token_bytes = base64.urlsafe_b64encode(dumped).decode("utf-8")
    return f"{token_bytes}.{sig}"

def verify_token(token: str):
    if not token:
        return None
    try:
        parts = token.split(".")
        if len(parts) != 2:
            return None
        dumped = base64.urlsafe_b64decode(parts[0].encode("utf-8"))
        expected_sig = hmac.new(SECRET_KEY.encode("utf-8"), dumped, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(parts[1], expected_sig):
            return None
        data = json.loads(dumped.decode("utf-8"))
        if data.get("exp", 0) < time.time():
            return None
        return data
    except Exception:
        return None

def format_ticket_display_id(ticket_id: int) -> str:
    return f"TKT-{200 + ticket_id}"

def parse_display_id(display_or_id):
    if isinstance(display_or_id, int):
        return display_or_id
    s = str(display_or_id).strip().upper()
    if s.startswith("TKT-"):
        val = int(s[4:])
        return val - 200
    return int(s)

def init_db(db_path=None):
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    conn = get_db(db_path)
    cur = conn.cursor()
    
    cur.executescript("""
    CREATE TABLE IF NOT EXISTS users (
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

    CREATE TABLE IF NOT EXISTS tickets (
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

    CREATE TABLE IF NOT EXISTS history (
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

    CREATE TABLE IF NOT EXISTS resolutions (
        resolution_id INTEGER PRIMARY KEY AUTOINCREMENT,
        ticket_id INTEGER NOT NULL UNIQUE,
        technician_id INTEGER NOT NULL,
        resolution_note TEXT NOT NULL,
        resolved_at TEXT NOT NULL,
        FOREIGN KEY (ticket_id) REFERENCES tickets(ticket_id),
        FOREIGN KEY (technician_id) REFERENCES users(user_id)
    );

    CREATE TABLE IF NOT EXISTS attachments (
        attachment_id INTEGER PRIMARY KEY AUTOINCREMENT,
        ticket_id INTEGER NOT NULL,
        file_name TEXT NOT NULL,
        file_type TEXT NOT NULL,
        file_path TEXT NOT NULL,
        uploaded_at TEXT NOT NULL,
        FOREIGN KEY (ticket_id) REFERENCES tickets(ticket_id)
    );
    """)

    # Seed demo users if empty
    cur.execute("SELECT COUNT(*) as count FROM users")
    count = cur.fetchone()["count"]
    if count == 0:
        seed_users = [
            # Reporters
            ("Arun Kumar (Student)", "student@rtc.edu", hash_password("stud123"), "reporter", "Computer Science", "+91 98765 43210", None, None, "Available"),
            ("Dr. Priya Sharma (Staff)", "staff@rtc.edu", hash_password("staff123"), "reporter", "Information Tech", "+91 98765 43211", None, None, "Available"),
            # Technicians
            ("Karthik Raja (Hardware/Network)", "tech1@rtc.edu", hash_password("tech123"), "technician", "IT Infrastructure", "+91 94432 10001", "Hardware/Network", "General (8 AM - 5 PM)", "Available"),
            ("Saravanan M (Electrical/Facility)", "tech2@rtc.edu", hash_password("tech123"), "technician", "Campus Facilities", "+91 94432 10002", "Electrical/Facility", "Evening (1 PM - 9 PM)", "Available"),
            # Admin
            ("Campus Infrastructure Admin", "admin@rtc.edu", hash_password("admin123"), "admin", "Central Campus IT", "+91 98400 99999", "System Admin", "24/7 Support", "Available")
        ]
        cur.executemany("""
            INSERT INTO users (name, email, password_hash, role, department, phone, specialization, shift, availability)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, seed_users)

        # Seed realistic demo tickets for Rathinam Technical Campus
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        past_1h = "2026-11-26T09:30:00Z"
        past_3h = "2026-11-26T07:15:00Z"
        past_1d = "2026-11-25T11:00:00Z"
        past_2d = "2026-11-24T14:20:00Z"
        past_3d = "2026-11-23T10:00:00Z"

        demo_tickets = [
            # Ticket 1: Open, High, A class impact
            ("Projector lamp flickering and overheating", "Main ceiling projector lamp goes black every 5 minutes during lectures.", "Hardware", "High", "A Block", "Computer Lab 1", "PROJECTOR-A1", "A Block - Computer Lab 1 (PROJECTOR-A1)", "Computer Science", "A class", 1, None, "Open", None, None, None, None, past_1h, past_1h),
            # Ticket 2: Assigned to tech1
            ("High latency & packet drop on subnet gateway", "Switch port experiencing intermittent CRC errors affecting entire lab row 2.", "Network", "Critical", "B Block", "Server Room", "CORE-SWITCH-01", "B Block - Server Room (CORE-SWITCH-01)", "IT Infrastructure", "An exam / event", 2, 3, "Assigned", None, None, None, "1.5 hours", past_3h, past_1h),
            # Ticket 3: In Progress by tech2
            ("AC unit leaking water over server rack battery backup", "Condensation drainage choked, dripping water near UPS rack.", "Facility", "Critical", "B Block", "Server Room", "AC-UNIT-SRV", "B Block - Server Room (AC-UNIT-SRV)", "Campus Facilities", "An exam / event", 2, 4, "In Progress", "Use with caution", "Yes", "Temporary drain tray installed; compressor coil being serviced.", "45 mins", past_1d, past_3h),
            # Ticket 4: Resolved by tech1
            ("Workstation RAM fault causing Kernel Panic", "Blue screen memory dump loop when compiling ROS models.", "Hardware", "Medium", "B Block", "Robotics Lab", "WORKSTATION-B1", "B Block - Robotics Lab (WORKSTATION-B1)", "Robotics Eng", "1 person", 1, 3, "Resolved", "Safe to use", "Yes", "Replaced bad 16GB DDR4 module in DIMM socket 2. Passmark memory test completed with zero errors.", "Completed", past_2d, past_1d),
            # Ticket 5: Resolved earlier on WORKSTATION-B1 to show repeat device tracking!
            ("Workstation display artifacts on GPU output", "Display freezing under heavy CAD render load.", "Hardware", "Medium", "B Block", "Robotics Lab", "WORKSTATION-B1", "B Block - Robotics Lab (WORKSTATION-B1)", "Robotics Eng", "1 person", 1, 3, "Resolved", "Safe to use", "Yes", "Updated Nvidia workstation driver and re-seated GPU PCIe bracket.", "Completed", past_3d, past_2d)
        ]

        for t in demo_tickets:
            cur.execute("""
                INSERT INTO tickets (title, description, category, priority, block, lab, device, location, department, impact, reporter_id, technician_id, status, safety, usable, explanation, eta, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, t)
            tid = cur.lastrowid
            
            # Seed history
            cur.execute("""
                INSERT INTO history (ticket_id, changed_by, old_status, new_status, note, changed_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (tid, t[10], None, "Open", "Ticket reported via campus portal", t[17]))

            if t[12] in ("Assigned", "In Progress", "Resolved"):
                cur.execute("""
                    INSERT INTO history (ticket_id, changed_by, old_status, new_status, note, changed_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (tid, 5, "Open", "Assigned", f"Assigned to technician ID {t[11]}", t[18]))

            if t[12] in ("In Progress", "Resolved"):
                cur.execute("""
                    INSERT INTO history (ticket_id, changed_by, old_status, new_status, note, changed_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (tid, t[11], "Assigned", "In Progress", "Technician inspected lab and initiated repair protocol", t[18]))

            if t[12] == "Resolved":
                cur.execute("""
                    INSERT INTO history (ticket_id, changed_by, old_status, new_status, note, changed_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (tid, t[11], "In Progress", "Resolved", t[15], t[18]))
                cur.execute("""
                    INSERT INTO resolutions (ticket_id, technician_id, resolution_note, resolved_at)
                    VALUES (?, ?, ?, ?)
                """, (tid, t[11], t[15], t[18]))

    conn.commit()
    conn.close()

if __name__ == "__main__":
    init_db()
    print("Database initialized and demo data seeded successfully.")
