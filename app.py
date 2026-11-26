import os
import sys
import re
import base64
import sqlite3
from datetime import datetime, timezone
from functools import wraps
from flask import Flask, request, jsonify, send_from_directory, g

from database import (
    get_db, init_db, hash_password, generate_token, verify_token,
    format_ticket_display_id, parse_display_id,
    CAMPUS_LOCATIONS, CATEGORIES, PRIORITIES, IMPACTS, STATUSES,
    SAFETY_OPTIONS, USABLE_OPTIONS, UPLOAD_DIR
)

app = Flask(__name__, static_folder="static")
app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024  # 5MB request limit

# Ensure DB and directories exist
init_db()

# Allowed image magic signatures and mime types
ALLOWED_SIGNATURES = {
    "jpg": (b"\xff\xd8\xff", "image/jpeg"),
    "jpeg": (b"\xff\xd8\xff", "image/jpeg"),
    "png": (b"\x89PNG\r\n\x1a\n", "image/png")
}

def utc_now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def auth_required(roles=None):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            auth_header = request.headers.get("Authorization", "")
            if not auth_header or not auth_header.startswith("Bearer "):
                return jsonify({"error": "Authentication required. Missing Bearer token."}), 401
            token = auth_header[7:].strip()
            user_data = verify_token(token)
            if not user_data:
                return jsonify({"error": "Invalid or expired session token."}), 401
            
            # Fetch user fresh from DB
            db = get_db()
            user = db.execute("SELECT user_id, name, email, role, department, phone, specialization, shift, availability FROM users WHERE user_id = ?", (user_data["user_id"],)).fetchone()
            db.close()
            if not user:
                return jsonify({"error": "User account no longer exists."}), 401
            
            g.user = dict(user)
            if roles and g.user["role"] not in roles:
                return jsonify({"error": f"Forbidden: '{g.user['role']}' cannot perform this action."}), 403
            return f(*args, **kwargs)
        return decorated
    return decorator

# --- Static Frontend Routes ---
@app.route("/")
def index():
    return send_from_directory("static", "index.html")

@app.route("/static/<path:path>")
def serve_static(path):
    return send_from_directory("static", path)

@app.route("/uploads/<path:filename>")
def serve_upload(filename):
    return send_from_directory(UPLOAD_DIR, filename)

# --- API Endpoints ---
@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "healthy",
        "service": "Smart Campus Issue Tracker",
        "institution": "Rathinam Technical Campus",
        "timestamp": utc_now_iso()
    }), 200

@app.route("/meta", methods=["GET"])
def get_meta():
    return jsonify({
        "categories": CATEGORIES,
        "priorities": PRIORITIES,
        "impacts": IMPACTS,
        "statuses": STATUSES,
        "safety_options": SAFETY_OPTIONS,
        "usable_options": USABLE_OPTIONS,
        "locations": CAMPUS_LOCATIONS
    }), 200

@app.route("/auth/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    email = data.get("email", "").strip().lower()
    password = data.get("password", "")

    if not email or not password:
        return jsonify({"error": "Email and password are required."}), 400

    hashed = hash_password(password)
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE LOWER(email) = ? AND password_hash = ?", (email, hashed)).fetchone()
    db.close()

    if not user:
        return jsonify({"error": "Invalid email or password credentials."}), 401

    token = generate_token(user["user_id"], user["role"], user["email"])
    return jsonify({
        "token": token,
        "user": {
            "user_id": user["user_id"],
            "name": user["name"],
            "email": user["email"],
            "role": user["role"],
            "department": user["department"],
            "phone": user["phone"],
            "specialization": user["specialization"],
            "shift": user["shift"],
            "availability": user["availability"]
        }
    }), 200

@app.route("/techs", methods=["GET"])
@auth_required(roles=["admin"])
def list_technicians():
    db = get_db()
    techs = db.execute("""
        SELECT u.user_id, u.name, u.email, u.department, u.phone, u.specialization, u.shift, u.availability,
               COUNT(CASE WHEN t.status IN ('Assigned', 'In Progress') THEN 1 END) as active_tickets
        FROM users u
        LEFT JOIN tickets t ON t.technician_id = u.user_id
        WHERE u.role = 'technician'
        GROUP BY u.user_id
        ORDER BY u.name ASC
    """).fetchall()
    db.close()
    return jsonify({"technicians": [dict(t) for t in techs]}), 200

@app.route("/tickets/duplicate-check", methods=["GET"])
@auth_required()
def duplicate_check():
    block = request.args.get("block", "").strip()
    lab = request.args.get("lab", "").strip()
    device = request.args.get("device", "").strip()

    if not block or not lab:
        return jsonify({"duplicate_warning": False, "matches": []}), 200

    db = get_db()
    query = """
        SELECT ticket_id, title, block, lab, device, priority, status, created_at
        FROM tickets
        WHERE block = ? AND lab = ? AND status != 'Resolved'
    """
    params = [block, lab]
    if device:
        query += " AND device = ?"
        params.append(device)

    rows = db.execute(query, params).fetchall()
    db.close()

    if rows:
        matches = [format_ticket_display_id(r["ticket_id"]) for r in rows]
        target = f"{device} in {lab}" if device else lab
        return jsonify({
            "duplicate_warning": True,
            "message": f"Potential duplicate issue found: {len(matches)} open ticket(s) currently active for {target} ({', '.join(matches)}).",
            "matches": matches,
            "open_tickets": [
                {
                    "display_id": format_ticket_display_id(r["ticket_id"]),
                    "title": r["title"],
                    "status": r["status"],
                    "priority": r["priority"]
                } for r in rows
            ]
        }), 200

    return jsonify({"duplicate_warning": False, "message": "No duplicate active tickets found.", "matches": []}), 200

@app.route("/tickets", methods=["POST"])
@auth_required(roles=["reporter", "admin"])
def create_ticket():
    data = request.get_json(silent=True) or {}
    
    title = data.get("title", "").strip()
    description = data.get("description", "").strip()
    category = data.get("category", "").strip()
    priority = data.get("priority", "").strip()
    block = data.get("block", "").strip()
    lab = data.get("lab", "").strip()
    device = (data.get("device") or "").strip() or None
    impact = (data.get("impact") or "1 person").strip()
    confirm_duplicate = bool(data.get("confirm_duplicate", False))
    photo_payload = data.get("photo") # optional base64 dict: {filename, data_base64}

    # Validation
    errors = []
    if not title:
        errors.append("Title is required.")
    if not description:
        errors.append("Description is required.")
    if not category:
        errors.append("Category is required.")
    elif category not in CATEGORIES:
        errors.append(f"Invalid category '{category}'. Must be one of: {', '.join(CATEGORIES)}")
    if not priority:
        errors.append("Priority is required.")
    elif priority not in PRIORITIES:
        errors.append(f"Invalid priority '{priority}'. Must be one of: {', '.join(PRIORITIES)}")
    if not block:
        errors.append("Block is required.")
    if not lab:
        errors.append("Lab is required.")
    if impact and impact not in IMPACTS:
        errors.append(f"Invalid impact '{impact}'. Must be one of: {', '.join(IMPACTS)}")

    if errors:
        return jsonify({"error": "Validation failed", "details": errors}), 400

    db = get_db()

    # Duplicate check on server side
    dup_query = "SELECT ticket_id FROM tickets WHERE block = ? AND lab = ? AND status != 'Resolved'"
    dup_params = [block, lab]
    if device:
        dup_query += " AND device = ?"
        dup_params.append(device)
    
    dup_rows = db.execute(dup_query, dup_params).fetchall()
    if dup_rows and not confirm_duplicate:
        matches = [format_ticket_display_id(r["ticket_id"]) for r in dup_rows]
        db.close()
        target = f"{device} in {lab}" if device else lab
        return jsonify({
            "duplicate_warning": True,
            "message": f"Active open ticket(s) found at {target} ({', '.join(matches)}). Please verify before submitting.",
            "matches": matches
        }), 409

    # Photo validation if provided in create payload
    attachment_record = None
    if photo_payload:
        fname = photo_payload.get("filename", "attachment.jpg")
        raw_b64 = photo_payload.get("data", "")
        if "," in raw_b64:
            raw_b64 = raw_b64.split(",", 1)[1]
        try:
            file_bytes = base64.b64decode(raw_b64)
        except Exception:
            db.close()
            return jsonify({"error": "Invalid base64 encoding for attachment."}), 400
        
        # Max 2MB
        if len(file_bytes) > 2 * 1024 * 1024:
            db.close()
            return jsonify({"error": "File size exceeds 2 MB limit."}), 400

        ext = fname.rsplit(".", 1)[-1].lower() if "." in fname else ""
        if ext not in ALLOWED_SIGNATURES:
            db.close()
            return jsonify({"error": f"Invalid file extension '.{ext}'. Allowed: jpg, jpeg, png."}), 400

        sig, mime = ALLOWED_SIGNATURES[ext]
        if not file_bytes.startswith(sig):
            db.close()
            return jsonify({"error": f"Invalid file signature/magic bytes. File does not match format '{ext}'."}), 400

        safe_filename = f"{int(time.time()*1000)}_{re.sub(r'[^a-zA-Z0-9_.-]', '_', fname)}"
        save_path = os.path.join(UPLOAD_DIR, safe_filename)
        with open(save_path, "wb") as f:
            f.write(file_bytes)
        attachment_record = (fname, mime, f"/uploads/{safe_filename}", utc_now_iso())

    now = utc_now_iso()
    location_str = f"{block} - {lab}" + (f" ({device})" if device else "")
    department = g.user.get("department") or "General"
    reporter_id = g.user["user_id"]

    try:
        cur = db.cursor()
        cur.execute("""
            INSERT INTO tickets (
                title, description, category, priority, block, lab, device, location,
                department, impact, reporter_id, technician_id, status, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'Open', ?, ?)
        """, (title, description, category, priority, block, lab, device, location_str, department, impact, reporter_id, now, now))
        ticket_id = cur.lastrowid

        # Write history row
        cur.execute("""
            INSERT INTO history (ticket_id, changed_by, old_status, new_status, note, changed_at)
            VALUES (?, ?, NULL, 'Open', 'Ticket created by reporter', ?)
        """, (ticket_id, reporter_id, now))

        if attachment_record:
            cur.execute("""
                INSERT INTO attachments (ticket_id, file_name, file_type, file_path, uploaded_at)
                VALUES (?, ?, ?, ?, ?)
            """, (ticket_id, attachment_record[0], attachment_record[1], attachment_record[2], attachment_record[3]))

        db.commit()
    except Exception as e:
        db.rollback()
        db.close()
        return jsonify({"error": f"Failed to create ticket: {str(e)}"}), 500

    db.close()
    return jsonify({
        "message": "Ticket created successfully.",
        "ticket_id": ticket_id,
        "display_id": format_ticket_display_id(ticket_id),
        "status": "Open"
    }), 201

@app.route("/tickets", methods=["GET"])
@auth_required()
def list_tickets():
    role = g.user["role"]
    user_id = g.user["user_id"]

    department_filter = request.args.get("department")
    priority_filter = request.args.get("priority")
    status_filter = request.args.get("status")
    category_filter = request.args.get("category")
    search = request.args.get("search", "").strip().lower()

    conditions = []
    params = []

    # Access control: reporter sees only own; technician sees only assigned; admin sees all
    if role == "reporter":
        conditions.append("t.reporter_id = ?")
        params.append(user_id)
    elif role == "technician":
        conditions.append("t.technician_id = ?")
        params.append(user_id)
    # admin has no user restriction

    if department_filter:
        conditions.append("t.department = ?")
        params.append(department_filter)
    if priority_filter:
        conditions.append("t.priority = ?")
        params.append(priority_filter)
    if status_filter:
        conditions.append("t.status = ?")
        params.append(status_filter)
    if category_filter:
        conditions.append("t.category = ?")
        params.append(category_filter)
    if search:
        conditions.append("(LOWER(t.title) LIKE ? OR LOWER(t.description) LIKE ? OR LOWER(t.device) LIKE ? OR LOWER(t.block) LIKE ? OR LOWER(t.lab) LIKE ?)")
        s = f"%{search}%"
        params.extend([s, s, s, s, s])

    where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""

    query = f"""
        SELECT t.*, 
               u_rep.name as reporter_name, u_rep.email as reporter_email,
               u_tech.name as technician_name, u_tech.phone as technician_phone,
               u_tech.specialization as technician_specialization, u_tech.shift as technician_shift,
               u_tech.availability as technician_availability,
               (SELECT COUNT(*) FROM attachments a WHERE a.ticket_id = t.ticket_id) as attachment_count,
               (SELECT COUNT(*) FROM tickets dev_t WHERE dev_t.device = t.device AND t.device IS NOT NULL) as device_ticket_count
        FROM tickets t
        LEFT JOIN users u_rep ON t.reporter_id = u_rep.user_id
        LEFT JOIN users u_tech ON t.technician_id = u_tech.user_id
        {where_clause}
        ORDER BY 
            CASE t.priority 
                WHEN 'Critical' THEN 1 
                WHEN 'High' THEN 2 
                WHEN 'Medium' THEN 3 
                WHEN 'Low' THEN 4 
                ELSE 5 
            END,
            t.created_at DESC
    """

    db = get_db()
    rows = db.execute(query, params).fetchall()
    db.close()

    result = []
    for r in rows:
        item = dict(r)
        item["display_id"] = format_ticket_display_id(item["ticket_id"])
        item["is_chronic_device"] = bool(item["device"] and item["device_ticket_count"] >= 3)
        
        # Privacy: reporter should only see technician profile card if assigned
        if role == "reporter" and not item["technician_id"]:
            item["technician_name"] = None
            item["technician_phone"] = None
            item["technician_specialization"] = None
            item["technician_shift"] = None
            item["technician_availability"] = None

        result.append(item)

    return jsonify({"tickets": result}), 200

@app.route("/tickets/<id_or_display>", methods=["GET"])
@auth_required()
def get_ticket(id_or_display):
    try:
        ticket_id = parse_display_id(id_or_display)
    except Exception:
        return jsonify({"error": "Invalid ticket ID format."}), 404

    db = get_db()
    ticket_row = db.execute("""
        SELECT t.*, 
               u_rep.name as reporter_name, u_rep.email as reporter_email, u_rep.department as reporter_dept,
               u_tech.name as technician_name, u_tech.phone as technician_phone,
               u_tech.specialization as technician_specialization, u_tech.shift as technician_shift,
               u_tech.availability as technician_availability
        FROM tickets t
        LEFT JOIN users u_rep ON t.reporter_id = u_rep.user_id
        LEFT JOIN users u_tech ON t.technician_id = u_tech.user_id
        WHERE t.ticket_id = ?
    """, (ticket_id,)).fetchone()

    if not ticket_row:
        db.close()
        return jsonify({"error": "Ticket not found."}), 404

    ticket = dict(ticket_row)

    # Check access permission
    role = g.user["role"]
    user_id = g.user["user_id"]
    if role == "reporter" and ticket["reporter_id"] != user_id:
        db.close()
        return jsonify({"error": "Forbidden: You cannot access other reporters' tickets."}), 403
    if role == "technician" and ticket["technician_id"] != user_id:
        db.close()
        return jsonify({"error": "Forbidden: Ticket is not assigned to you."}), 403

    # Technician profile card shown to reporter ONLY after assignment
    if role == "reporter" and not ticket["technician_id"]:
        ticket["technician_name"] = None
        ticket["technician_phone"] = None
        ticket["technician_specialization"] = None
        ticket["technician_shift"] = None
        ticket["technician_availability"] = None

    # Fetch history
    history_rows = db.execute("""
        SELECT h.*, u.name as changed_by_name, u.role as changed_by_role
        FROM history h
        JOIN users u ON h.changed_by = u.user_id
        WHERE h.ticket_id = ?
        ORDER BY h.changed_at ASC
    """, (ticket_id,)).fetchall()
    ticket["history"] = [dict(h) for h in history_rows]

    # Fetch resolution if any
    res_row = db.execute("""
        SELECT r.*, u.name as technician_name
        FROM resolutions r
        JOIN users u ON r.technician_id = u.user_id
        WHERE r.ticket_id = ?
    """, (ticket_id,)).fetchone()
    ticket["resolution"] = dict(res_row) if res_row else None

    # Fetch attachments
    att_rows = db.execute("SELECT * FROM attachments WHERE ticket_id = ? ORDER BY uploaded_at ASC", (ticket_id,)).fetchall()
    ticket["attachments"] = [dict(a) for a in att_rows]

    # Device history & repeat problem check (in last 30 days or total)
    if ticket.get("device"):
        dev_rows = db.execute("""
            SELECT ticket_id, title, status, priority, created_at
            FROM tickets
            WHERE device = ? AND ticket_id != ?
            ORDER BY created_at DESC
        """, (ticket["device"], ticket_id)).fetchall()
        ticket["device_history"] = [
            {
                "display_id": format_ticket_display_id(d["ticket_id"]),
                "title": d["title"],
                "status": d["status"],
                "priority": d["priority"],
                "created_at": d["created_at"]
            } for d in dev_rows
        ]
        ticket["device_total_tickets"] = len(ticket["device_history"]) + 1
        ticket["is_chronic_device"] = ticket["device_total_tickets"] >= 3
    else:
        ticket["device_history"] = []
        ticket["device_total_tickets"] = 0
        ticket["is_chronic_device"] = False

    ticket["display_id"] = format_ticket_display_id(ticket["ticket_id"])
    db.close()

    return jsonify({"ticket": ticket}), 200

@app.route("/tickets/<id_or_display>/assign", methods=["PATCH"])
@auth_required(roles=["admin"])
def assign_ticket(id_or_display):
    try:
        ticket_id = parse_display_id(id_or_display)
    except Exception:
        return jsonify({"error": "Invalid ticket ID format."}), 404

    data = request.get_json(silent=True) or {}
    technician_id = data.get("technician_id")

    if not technician_id:
        return jsonify({"error": "technician_id is required."}), 400

    db = get_db()
    # Check ticket existence
    ticket = db.execute("SELECT ticket_id, status FROM tickets WHERE ticket_id = ?", (ticket_id,)).fetchone()
    if not ticket:
        db.close()
        return jsonify({"error": "Ticket not found."}), 404

    # Target user must have role technician
    tech = db.execute("SELECT user_id, name, role FROM users WHERE user_id = ?", (technician_id,)).fetchone()
    if not tech or tech["role"] != "technician":
        db.close()
        return jsonify({"error": "Target user must exist and have the 'technician' role."}), 400

    now = utc_now_iso()
    admin_id = g.user["user_id"]

    try:
        cur = db.cursor()
        # Atomic conditional update: WHERE ticket_id = ? AND status = 'Open'
        # Ensures that if two admins assign at the same time, only one wins and the second gets 409
        cur.execute("""
            UPDATE tickets
            SET technician_id = ?, status = 'Assigned', updated_at = ?
            WHERE ticket_id = ? AND status = 'Open'
        """, (technician_id, now, ticket_id))

        if cur.rowcount == 0:
            db.rollback()
            # Check current status
            curr = db.execute("SELECT status FROM tickets WHERE ticket_id = ?", (ticket_id,)).fetchone()
            db.close()
            curr_status = curr["status"] if curr else "Unknown"
            return jsonify({
                "error": f"Conflict: Ticket {format_ticket_display_id(ticket_id)} is in '{curr_status}' state (must be 'Open' to assign)."
            }), 409

        # Append history in the SAME transaction
        cur.execute("""
            INSERT INTO history (ticket_id, changed_by, old_status, new_status, note, changed_at)
            VALUES (?, ?, 'Open', 'Assigned', ?, ?)
        """, (ticket_id, admin_id, f"Assigned to technician {tech['name']}", now))

        db.commit()
    except Exception as e:
        db.rollback()
        db.close()
        return jsonify({"error": f"Database transaction failed: {str(e)}"}), 500

    db.close()
    return jsonify({
        "message": f"Ticket assigned to {tech['name']} successfully.",
        "status": "Assigned",
        "technician_id": technician_id
    }), 200

@app.route("/tickets/<id_or_display>/status", methods=["PATCH"])
@auth_required()
def update_status(id_or_display):
    try:
        ticket_id = parse_display_id(id_or_display)
    except Exception:
        return jsonify({"error": "Invalid ticket ID format."}), 404

    data = request.get_json(silent=True) or {}
    new_status = data.get("status")
    note = (data.get("note") or "").strip()
    reason = (data.get("reason") or note).strip()
    
    # Resolution specific fields
    safety = data.get("safety")
    usable_meanwhile = data.get("usable_meanwhile") or data.get("usable")
    simple_explanation = (data.get("simple_explanation") or data.get("explanation") or "").strip()
    eta = (data.get("eta") or "").strip()

    if not new_status:
        return jsonify({"error": "Target 'status' field is required."}), 400

    db = get_db()
    ticket = db.execute("SELECT * FROM tickets WHERE ticket_id = ?", (ticket_id,)).fetchone()
    if not ticket:
        db.close()
        return jsonify({"error": "Ticket not found."}), 404

    old_status = ticket["status"]
    user_id = g.user["user_id"]
    user_role = g.user["role"]
    now = utc_now_iso()

    # Rule 1: Start work: Assigned -> In Progress
    # Allowed for assigned technician (or admin)
    if new_status == "In Progress":
        if old_status != "Assigned":
            db.close()
            return jsonify({"error": f"Cannot transition from '{old_status}' to 'In Progress'. Must be in 'Assigned' state."}), 400
        if user_role not in ["technician", "admin"]:
            db.close()
            return jsonify({"error": "Forbidden: Only technician or admin can start work."}), 403
        if user_role == "technician" and ticket["technician_id"] != user_id:
            db.close()
            return jsonify({"error": "Forbidden: Only the assigned technician can start work on this ticket."}), 403

        try:
            cur = db.cursor()
            cur.execute("""
                UPDATE tickets
                SET status = 'In Progress', updated_at = ?,
                    eta = COALESCE(?, eta)
                WHERE ticket_id = ?
            """, (now, eta or None, ticket_id))
            cur.execute("""
                INSERT INTO history (ticket_id, changed_by, old_status, new_status, note, changed_at)
                VALUES (?, ?, 'Assigned', 'In Progress', ?, ?)
            """, (ticket_id, user_id, note or "Technician started work and is actively investigating.", now))
            db.commit()
        except Exception as e:
            db.rollback()
            db.close()
            return jsonify({"error": str(e)}), 500
        db.close()
        return jsonify({"message": "Ticket is now In Progress.", "status": "In Progress"}), 200

    # Rule 2: Resolve: In Progress -> Resolved
    # Assigned technician only, status must be In Progress, resolution note REQUIRED.
    elif new_status == "Resolved":
        if old_status != "In Progress":
            db.close()
            return jsonify({"error": f"Cannot resolve ticket from '{old_status}'. Status must be 'In Progress'."}), 400
        if user_role != "technician":
            db.close()
            return jsonify({"error": "Forbidden: Only assigned technician can resolve tickets."}), 403
        if ticket["technician_id"] != user_id:
            db.close()
            return jsonify({"error": "Forbidden: Only the assigned technician can resolve this ticket."}), 403
        if not note and not simple_explanation:
            db.close()
            return jsonify({"error": "Resolution note / explanation is required to resolve a ticket."}), 400

        res_note = note or simple_explanation
        safety_val = safety if safety in SAFETY_OPTIONS else "Safe to use"
        usable_val = usable_meanwhile if usable_meanwhile in USABLE_OPTIONS else "Yes"

        try:
            cur = db.cursor()
            cur.execute("""
                UPDATE tickets
                SET status = 'Resolved', updated_at = ?,
                    safety = ?, usable = ?, explanation = ?, eta = ?
                WHERE ticket_id = ?
            """, (now, safety_val, usable_val, simple_explanation or res_note, eta or "Completed", ticket_id))

            # Resolutions table insert or replace
            cur.execute("""
                INSERT OR REPLACE INTO resolutions (ticket_id, technician_id, resolution_note, resolved_at)
                VALUES (?, ?, ?, ?)
            """, (ticket_id, user_id, res_note, now))

            # History row
            cur.execute("""
                INSERT INTO history (ticket_id, changed_by, old_status, new_status, note, changed_at)
                VALUES (?, ?, 'In Progress', 'Resolved', ?, ?)
            """, (ticket_id, user_id, res_note, now))
            db.commit()
        except Exception as e:
            db.rollback()
            db.close()
            return jsonify({"error": str(e)}), 500
        db.close()
        return jsonify({"message": "Ticket resolved successfully.", "status": "Resolved"}), 200

    # Rule 3: Return/reassign: admin only, from Assigned/In Progress back to Open, reason REQUIRED, clears technician
    elif new_status == "Open" and old_status in ["Assigned", "In Progress"]:
        if user_role != "admin":
            db.close()
            return jsonify({"error": "Forbidden: Only admins can return a ticket to Open."}), 403
        if not reason:
            db.close()
            return jsonify({"error": "Return reason is required when re-opening/unassigning an active ticket."}), 400

        try:
            cur = db.cursor()
            cur.execute("""
                UPDATE tickets
                SET status = 'Open', technician_id = NULL, updated_at = ?
                WHERE ticket_id = ?
            """, (now, ticket_id))
            cur.execute("""
                INSERT INTO history (ticket_id, changed_by, old_status, new_status, note, changed_at)
                VALUES (?, ?, ?, 'Open', ?, ?)
            """, (ticket_id, user_id, old_status, f"Returned to queue by admin: {reason}", now))
            db.commit()
        except Exception as e:
            db.rollback()
            db.close()
            return jsonify({"error": str(e)}), 500
        db.close()
        return jsonify({"message": "Ticket returned to Open queue.", "status": "Open"}), 200

    # Rule 4: Reopen: only the original reporter, from Resolved -> Open ("Issue still persists")
    elif new_status == "Open" and old_status == "Resolved":
        if user_role != "reporter" or ticket["reporter_id"] != user_id:
            db.close()
            return jsonify({"error": "Forbidden: Only the original ticket reporter can reopen a resolved ticket."}), 403

        reopen_note = note or "Issue still persists after resolution."
        try:
            cur = db.cursor()
            cur.execute("""
                UPDATE tickets
                SET status = 'Open', updated_at = ?
                WHERE ticket_id = ?
            """, (now, ticket_id))
            cur.execute("""
                INSERT INTO history (ticket_id, changed_by, old_status, new_status, note, changed_at)
                VALUES (?, ?, 'Resolved', 'Open', ?, ?)
            """, (ticket_id, user_id, f"Reopened by reporter: {reopen_note}", now))
            db.commit()
        except Exception as e:
            db.rollback()
            db.close()
            return jsonify({"error": str(e)}), 500
        db.close()
        return jsonify({"message": "Ticket reopened.", "status": "Open"}), 200

    # Anything else -> 400
    db.close()
    return jsonify({"error": f"Invalid status transition from '{old_status}' to '{new_status}' for role '{user_role}'."}), 400

@app.route("/tickets/<id_or_display>/attachments", methods=["POST"])
@auth_required()
def upload_attachment(id_or_display):
    try:
        ticket_id = parse_display_id(id_or_display)
    except Exception:
        return jsonify({"error": "Invalid ticket ID format."}), 404

    db = get_db()
    ticket = db.execute("SELECT * FROM tickets WHERE ticket_id = ?", (ticket_id,)).fetchone()
    if not ticket:
        db.close()
        return jsonify({"error": "Ticket not found."}), 404

    role = g.user["role"]
    user_id = g.user["user_id"]
    if role == "reporter" and ticket["reporter_id"] != user_id:
        db.close()
        return jsonify({"error": "Forbidden: Cannot attach files to tickets you do not own."}), 403
    if role == "technician" and ticket["technician_id"] != user_id:
        db.close()
        return jsonify({"error": "Forbidden: Cannot attach files to unassigned tickets."}), 403

    filename = None
    file_bytes = None
    content_type_header = request.content_type or ""

    if "multipart/form-data" in content_type_header:
        if 'file' not in request.files:
            db.close()
            return jsonify({"error": "No file part in multipart request."}), 400
        uploaded_file = request.files['file']
        filename = uploaded_file.filename
        file_bytes = uploaded_file.read()
    else:
        data = request.get_json(silent=True) or {}
        filename = data.get("filename", "upload.jpg")
        raw_b64 = data.get("data", "")
        if "," in raw_b64:
            raw_b64 = raw_b64.split(",", 1)[1]
        try:
            file_bytes = base64.b64decode(raw_b64)
        except Exception:
            db.close()
            return jsonify({"error": "Invalid base64 payload."}), 400

    if not file_bytes:
        db.close()
        return jsonify({"error": "Empty file content."}), 400

    # Validate max 2 MB
    if len(file_bytes) > 2 * 1024 * 1024:
        db.close()
        return jsonify({"error": "File size exceeds maximum 2 MB limit."}), 400

    # Validate extension
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext not in ALLOWED_SIGNATURES:
        db.close()
        return jsonify({"error": f"Invalid extension '.{ext}'. Only jpg, jpeg, png files are allowed."}), 400

    # Validate signature (magic bytes)
    sig, mime = ALLOWED_SIGNATURES[ext]
    if not file_bytes.startswith(sig):
        db.close()
        return jsonify({"error": f"Invalid magic signature for '{ext}'. File does not match image format."}), 400

    safe_name = f"{int(time.time()*1000)}_{re.sub(r'[^a-zA-Z0-9_.-]', '_', filename)}"
    save_path = os.path.join(UPLOAD_DIR, safe_name)
    with open(save_path, "wb") as f:
        f.write(file_bytes)

    now = utc_now_iso()
    file_url = f"/uploads/{safe_name}"

    try:
        cur = db.cursor()
        cur.execute("""
            INSERT INTO attachments (ticket_id, file_name, file_type, file_path, uploaded_at)
            VALUES (?, ?, ?, ?, ?)
        """, (ticket_id, filename, mime, file_url, now))
        att_id = cur.lastrowid
        db.commit()
    except Exception as e:
        db.rollback()
        db.close()
        return jsonify({"error": str(e)}), 500

    db.close()
    return jsonify({
        "message": "File uploaded successfully.",
        "attachment_id": att_id,
        "file_name": filename,
        "file_url": file_url
    }), 201

@app.route("/dashboard/user-stats", methods=["GET"])
@auth_required()
def get_user_stats():
    user_id = g.user["user_id"]
    role = g.user["role"]
    db = get_db()

    if role == "reporter":
        total_row = db.execute("SELECT COUNT(*) as c FROM tickets WHERE reporter_id = ?", (user_id,)).fetchone()
        open_row = db.execute("SELECT COUNT(*) as c FROM tickets WHERE reporter_id = ? AND status = 'Open'", (user_id,)).fetchone()
        assigned_row = db.execute("SELECT COUNT(*) as c FROM tickets WHERE reporter_id = ? AND status = 'Assigned'", (user_id,)).fetchone()
        progress_row = db.execute("SELECT COUNT(*) as c FROM tickets WHERE reporter_id = ? AND status = 'In Progress'", (user_id,)).fetchone()
        resolved_row = db.execute("SELECT COUNT(*) as c FROM tickets WHERE reporter_id = ? AND status = 'Resolved'", (user_id,)).fetchone()
        
        # Recent activity for this reporter (from history)
        recent_activity_rows = db.execute("""
            SELECT h.ticket_id, h.old_status, h.new_status, h.note, h.changed_at,
                   t.title, u.name as changed_by_name, u.role as changed_by_role
            FROM history h
            JOIN tickets t ON h.ticket_id = t.ticket_id
            JOIN users u ON h.changed_by = u.user_id
            WHERE t.reporter_id = ?
            ORDER BY h.changed_at DESC
            LIMIT 6
        """, (user_id,)).fetchall()

        # Campus notice / announcement
        announcement = {
            "title": "Scheduled Campus Network & Power Maintenance",
            "date": "Nov 28, 2026 - 18:00 to 22:00 IST",
            "description": "Core switch maintenance scheduled in B Block Server Room. Subnet access may experience minor failover latency.",
            "type": "info"
        }

        # Calculate reporter's average resolution hours
        res_rows = db.execute("""
            SELECT t.created_at, r.resolved_at
            FROM resolutions r
            JOIN tickets t ON r.ticket_id = t.ticket_id
            WHERE t.reporter_id = ?
        """, (user_id,)).fetchall()
        diffs = []
        for r in res_rows:
            try:
                c_time = datetime.fromisoformat(r["created_at"].replace("Z", "+00:00"))
                res_time = datetime.fromisoformat(r["resolved_at"].replace("Z", "+00:00"))
                diffs.append((res_time - c_time).total_seconds() / 3600.0)
            except Exception:
                continue
        avg_res = round(sum(diffs) / len(diffs), 1) if diffs else None

        db.close()
        return jsonify({
            "total_tickets": total_row["c"] if total_row else 0,
            "open_tickets": open_row["c"] if open_row else 0,
            "assigned_tickets": assigned_row["c"] if assigned_row else 0,
            "in_progress_tickets": progress_row["c"] if progress_row else 0,
            "resolved_tickets": resolved_row["c"] if resolved_row else 0,
            "avg_resolution_hours": avg_res,
            "recent_activity": [
                {
                    "display_id": format_ticket_display_id(a["ticket_id"]),
                    "ticket_id": a["ticket_id"],
                    "title": a["title"],
                    "old_status": a["old_status"],
                    "new_status": a["new_status"],
                    "note": a["note"],
                    "changed_at": a["changed_at"],
                    "changed_by": f"{a['changed_by_name']} ({a['changed_by_role']})"
                } for a in recent_activity_rows
            ],
            "announcement": announcement
        }), 200

    elif role == "technician":
        assigned_row = db.execute("SELECT COUNT(*) as c FROM tickets WHERE technician_id = ? AND status = 'Assigned'", (user_id,)).fetchone()
        progress_row = db.execute("SELECT COUNT(*) as c FROM tickets WHERE technician_id = ? AND status = 'In Progress'", (user_id,)).fetchone()
        resolved_row = db.execute("SELECT COUNT(*) as c FROM tickets WHERE technician_id = ? AND status = 'Resolved'", (user_id,)).fetchone()
        total_row = db.execute("SELECT COUNT(*) as c FROM tickets WHERE technician_id = ?", (user_id,)).fetchone()
        high_pri_row = db.execute("SELECT COUNT(*) as c FROM tickets WHERE technician_id = ? AND status IN ('Assigned', 'In Progress') AND priority IN ('High', 'Critical')", (user_id,)).fetchone()

        # Unassigned pending queue in campus
        unassigned_campus_row = db.execute("SELECT COUNT(*) as c FROM tickets WHERE status = 'Open' AND technician_id IS NULL").fetchone()

        # Tech recent activity
        recent_activity_rows = db.execute("""
            SELECT h.ticket_id, h.old_status, h.new_status, h.note, h.changed_at,
                   t.title, u.name as changed_by_name, u.role as changed_by_role
            FROM history h
            JOIN tickets t ON h.ticket_id = t.ticket_id
            JOIN users u ON h.changed_by = u.user_id
            WHERE t.technician_id = ?
            ORDER BY h.changed_at DESC
            LIMIT 6
        """, (user_id,)).fetchall()

        # Tech average resolution hours
        res_rows = db.execute("""
            SELECT t.created_at, r.resolved_at
            FROM resolutions r
            JOIN tickets t ON r.ticket_id = t.ticket_id
            WHERE r.technician_id = ?
        """, (user_id,)).fetchall()
        diffs = []
        for r in res_rows:
            try:
                c_time = datetime.fromisoformat(r["created_at"].replace("Z", "+00:00"))
                res_time = datetime.fromisoformat(r["resolved_at"].replace("Z", "+00:00"))
                diffs.append((res_time - c_time).total_seconds() / 3600.0)
            except Exception:
                continue
        avg_res = round(sum(diffs) / len(diffs), 1) if diffs else None

        db.close()
        return jsonify({
            "assigned_to_me": (assigned_row["c"] if assigned_row else 0) + (progress_row["c"] if progress_row else 0),
            "pending_assigned": assigned_row["c"] if assigned_row else 0,
            "in_progress": progress_row["c"] if progress_row else 0,
            "resolved_by_me": resolved_row["c"] if resolved_row else 0,
            "total_handled": total_row["c"] if total_row else 0,
            "high_priority_active": high_pri_row["c"] if high_pri_row else 0,
            "campus_unassigned_queue": unassigned_campus_row["c"] if unassigned_campus_row else 0,
            "avg_resolution_hours": avg_res,
            "recent_activity": [
                {
                    "display_id": format_ticket_display_id(a["ticket_id"]),
                    "ticket_id": a["ticket_id"],
                    "title": a["title"],
                    "old_status": a["old_status"],
                    "new_status": a["new_status"],
                    "note": a["note"],
                    "changed_at": a["changed_at"],
                    "changed_by": f"{a['changed_by_name']} ({a['changed_by_role']})"
                } for a in recent_activity_rows
            ]
        }), 200

    else:
        # Admin: return brief system health overview
        total_row = db.execute("SELECT COUNT(*) as c FROM tickets").fetchone()
        open_row = db.execute("SELECT COUNT(*) as c FROM tickets WHERE status != 'Resolved'").fetchone()
        resolved_row = db.execute("SELECT COUNT(*) as c FROM tickets WHERE status = 'Resolved'").fetchone()
        tech_count_row = db.execute("SELECT COUNT(*) as c FROM users WHERE role = 'technician'").fetchone()
        db.close()
        return jsonify({
            "total_tickets": total_row["c"] if total_row else 0,
            "open_tickets": open_row["c"] if open_row else 0,
            "resolved_tickets": resolved_row["c"] if resolved_row else 0,
            "active_technicians": tech_count_row["c"] if tech_count_row else 0
        }), 200


@app.route("/dashboard/metrics", methods=["GET"])
@auth_required(roles=["admin"])
def get_metrics():
    db = get_db()
    
    # open_count = tickets where status != 'Resolved'
    open_count_row = db.execute("SELECT COUNT(*) as cnt FROM tickets WHERE status != 'Resolved'").fetchone()
    open_count = open_count_row["cnt"] if open_count_row else 0

    # unassigned_count
    unassigned_row = db.execute("SELECT COUNT(*) as cnt FROM tickets WHERE status = 'Open' AND technician_id IS NULL").fetchone()
    unassigned_count = unassigned_row["cnt"] if unassigned_row else 0

    # avg_resolution_hours = mean(resolved_at - created_at) in hours over resolved tickets
    resolved_rows = db.execute("""
        SELECT t.created_at, r.resolved_at
        FROM resolutions r
        JOIN tickets t ON r.ticket_id = t.ticket_id
    """).fetchall()

    diffs = []
    for r in resolved_rows:
        try:
            # Parse ISO formats (e.g. 2026-11-26T09:30:00Z or without Z)
            c_str = r["created_at"].replace("Z", "+00:00")
            res_str = r["resolved_at"].replace("Z", "+00:00")
            c_time = datetime.fromisoformat(c_str)
            res_time = datetime.fromisoformat(res_str)
            seconds = (res_time - c_time).total_seconds()
            if seconds >= 0:
                diffs.append(seconds / 3600.0)
        except Exception:
            continue

    avg_resolution_hours = round(sum(diffs) / len(diffs), 2) if diffs else 0.0

    # Tickets by block (heatmap-style)
    block_rows = db.execute("""
        SELECT block, COUNT(*) as count,
               COUNT(CASE WHEN status != 'Resolved' THEN 1 END) as open_count,
               COUNT(CASE WHEN priority = 'Critical' THEN 1 END) as critical_count
        FROM tickets
        GROUP BY block
        ORDER BY count DESC
    """).fetchall()
    by_block = [dict(b) for b in block_rows]

    # Tickets by category
    cat_rows = db.execute("""
        SELECT category, COUNT(*) as count,
               COUNT(CASE WHEN status != 'Resolved' THEN 1 END) as open_count
        FROM tickets
        GROUP BY category
    """).fetchall()
    by_category = [dict(c) for c in cat_rows]

    # Tickets by priority
    pri_rows = db.execute("""
        SELECT priority, COUNT(*) as count,
               COUNT(CASE WHEN status != 'Resolved' THEN 1 END) as open_count
        FROM tickets
        GROUP BY priority
    """).fetchall()
    by_priority = [dict(p) for p in pri_rows]

    # Technician workload
    tech_rows = db.execute("""
        SELECT u.user_id, u.name, u.specialization, u.shift, u.availability,
               COUNT(CASE WHEN t.status IN ('Assigned', 'In Progress') THEN 1 END) as active_tickets,
               COUNT(CASE WHEN t.status = 'Resolved' THEN 1 END) as resolved_tickets
        FROM users u
        LEFT JOIN tickets t ON u.user_id = t.technician_id
        WHERE u.role = 'technician'
        GROUP BY u.user_id
        ORDER BY active_tickets DESC
    """).fetchall()
    technician_workload = [dict(t) for t in tech_rows]

    # Chronic / repeat devices (devices with >= 3 tickets)
    chronic_rows = db.execute("""
        SELECT device, block, lab, COUNT(*) as ticket_count,
               MAX(created_at) as last_reported,
               COUNT(CASE WHEN status != 'Resolved' THEN 1 END) as open_count
        FROM tickets
        WHERE device IS NOT NULL AND device != ''
        GROUP BY device
        HAVING ticket_count >= 3
        ORDER BY ticket_count DESC
    """).fetchall()
    chronic_devices = [dict(cd) for cd in chronic_rows]

    # High impact / urgent active tickets (impact = 'An exam / event' or 'A class' with Critical/High)
    urgent_rows = db.execute("""
        SELECT ticket_id, title, priority, impact, block, lab, device, status, created_at
        FROM tickets
        WHERE status != 'Resolved' AND (impact = 'An exam / event' OR priority = 'Critical')
        ORDER BY created_at ASC
    """).fetchall()
    urgent_tickets = [
        {
            "display_id": format_ticket_display_id(u["ticket_id"]),
            "title": u["title"],
            "priority": u["priority"],
            "impact": u["impact"],
            "location": f"{u['block']} - {u['lab']}" + (f" ({u['device']})" if u['device'] else ""),
            "status": u["status"],
            "created_at": u["created_at"]
        } for u in urgent_rows
    ]

    db.close()

    return jsonify({
        "open_count": open_count,
        "unassigned_count": unassigned_count,
        "avg_resolution_hours": avg_resolution_hours,
        "resolved_total": len(diffs),
        "by_block": by_block,
        "by_category": by_category,
        "by_priority": by_priority,
        "technician_workload": technician_workload,
        "chronic_devices": chronic_devices,
        "urgent_tickets": urgent_tickets
    }), 200

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5001))
    print(f"Starting Smart Campus Issue Tracker on http://127.0.0.1:{port}")
    app.run(host="0.0.0.0", port=port, debug=False)

