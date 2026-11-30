import sqlite3
import hashlib
import secrets
import re
from pathlib import Path
from datetime import datetime, timedelta

DB_PATH = Path(__file__).with_name("attendance.db")

PASSWORD_ITERATIONS = 250000
OTP_VALID_MINUTES = 5
MAX_OTP_ATTEMPTS = 5


# -------------------------
# DATABASE CONNECTION
# -------------------------

def connect():
    con = sqlite3.connect(DB_PATH, timeout=20)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    return con


# -------------------------
# PASSWORD HASHING
# -------------------------

def hash_password(password):

    salt = secrets.token_hex(16)

    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        PASSWORD_ITERATIONS
    ).hex()

    return salt + "$" + digest


def hash_password_with_salt(password, salt):

    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        PASSWORD_ITERATIONS
    ).hex()

    return salt + "$" + digest


def verify_password(password, stored):

    try:
        salt, _ = stored.split("$", 1)

        return secrets.compare_digest(
            hash_password_with_salt(password, salt),
            stored
        )

    except (AttributeError, ValueError):
        return False


def _hash_otp(otp, salt):

    return hashlib.sha256(
        (salt + otp).encode("utf-8")
    ).hexdigest()


# -------------------------
# INITIALIZE DATABASE
# -------------------------

def init_db():

    with connect() as con:

        # CREATE TABLES
        con.executescript("""

        CREATE TABLE IF NOT EXISTS users(
            username TEXT PRIMARY KEY,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            student_id TEXT,
            email TEXT
        );

        CREATE TABLE IF NOT EXISTS students(
            student_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            folder_name TEXT UNIQUE,
            created_at TEXT
        );

        CREATE TABLE IF NOT EXISTS sessions(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            subject TEXT NOT NULL,
            class_name TEXT NOT NULL,
            token TEXT UNIQUE NOT NULL,
            starts_at TEXT NOT NULL,
            ends_at TEXT NOT NULL,
            status TEXT DEFAULT 'active',
            created_by TEXT,
            created_at TEXT
        );

        CREATE TABLE IF NOT EXISTS attendance(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id TEXT NOT NULL,
            session_id INTEGER NOT NULL,
            marked_at TEXT,
            method TEXT,
            UNIQUE(student_id, session_id),
            FOREIGN KEY(student_id)
                REFERENCES students(student_id),
            FOREIGN KEY(session_id)
                REFERENCES sessions(id)
        );

        """)

        # MIGRATE EXISTING USERS TABLE
        columns = {
            row["name"]
            for row in con.execute(
                "PRAGMA table_info(users)"
            ).fetchall()
        }

        if "email" not in columns:
            con.execute(
                "ALTER TABLE users ADD COLUMN email TEXT"
            )

        # CREATE PASSWORD RESET TABLE
        con.execute("""
            CREATE TABLE IF NOT EXISTS password_reset(
                username TEXT PRIMARY KEY,
                otp_hash TEXT NOT NULL,
                otp_salt TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                attempts INTEGER DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY(username)
                    REFERENCES users(username)
                    ON DELETE CASCADE
            )
        """)

        # CREATE DEFAULT ADMIN
        admin = con.execute(
            "SELECT username FROM users WHERE username = ?",
            ("admin",)
        ).fetchone()

        if not admin:
            con.execute(
                """
                INSERT INTO users
                (username, password_hash, role, student_id, email)
                VALUES (?, ?, ?, NULL, NULL)
                """,
                (
                    "admin",
                    hash_password("ChangeMe123!"),
                    "admin"
                )
            )
# -------------------------
# LOGIN
# -------------------------

def create_password_reset(username, email):
    with connect() as con:

        user = con.execute(
            """
            SELECT username, email
            FROM users
            WHERE username = ? AND email = ?
            """,
            (username, email)
        ).fetchone()

        if not user:
            return False, "Username ya registered email incorrect hai."

        otp = str(secrets.randbelow(900000) + 100000)

        otp_salt = secrets.token_hex(16)
        otp_hash = hash_password(otp, otp_salt)

        expires_at = (
            datetime.now() + timedelta(minutes=5)
        ).isoformat()

        con.execute(
            """
            INSERT OR REPLACE INTO password_reset
            (username, otp_hash, otp_salt, expires_at, attempts, created_at)
            VALUES (?, ?, ?, ?, 0, ?)
            """,
            (
                username,
                otp_hash,
                otp_salt,
                expires_at,
                datetime.now().isoformat()
            )
        )

    return True, otp


def send_reset_otp_email(receiver_email, otp):

    try:
        msg = EmailMessage()

        msg["Subject"] = "Smart Attendance - Password Reset OTP"
        msg["From"] = st.secrets["EMAIL_ADDRESS"]
        msg["To"] = receiver_email

        msg.set_content(
            f"""
Your Smart Attendance System password reset OTP is:

{otp}

This OTP is valid for 5 minutes.

Do not share this OTP with anyone.
"""
        )

        with smtplib.SMTP_SSL(
            "smtp.gmail.com", 465
        ) as smtp:

            smtp.login(
                st.secrets["EMAIL_ADDRESS"],
                st.secrets["EMAIL_APP_PASSWORD"]
            )

            smtp.send_message(msg)

        return True, "OTP email sent successfully."

    except Exception:
        return False, "Email send nahi hua. Gmail settings check karo."


def verify_reset_otp(username, otp):

    with connect() as con:

        record = con.execute(
            """
            SELECT otp_hash, otp_salt, expires_at, attempts
            FROM password_reset
            WHERE username = ?
            """,
            (username,)
        ).fetchone()

        if not record:
            return False, "Pehle OTP request karo."

        if record["attempts"] >= 5:
            con.execute(
                "DELETE FROM password_reset WHERE username = ?",
                (username,)
            )
            return False, "Maximum attempts reached. New OTP request karo."

        if datetime.now() > datetime.fromisoformat(record["expires_at"]):
            con.execute(
                "DELETE FROM password_reset WHERE username = ?",
                (username,)
            )
            return False, "OTP expire ho gaya. New OTP request karo."

        entered_hash = hash_password(otp, record["otp_salt"])

        if entered_hash != record["otp_hash"]:
            con.execute(
                """
                UPDATE password_reset
                SET attempts = attempts + 1
                WHERE username = ?
                """,
                (username,)
            )
            return False, "Incorrect OTP."

        return True, "OTP verified successfully."


def reset_password_with_otp(username, otp, new_password):

    verified, message = verify_reset_otp(username, otp)

    if not verified:
        return False, message

    salt, password_hash = hash_password(new_password)

    with connect() as con:

        con.execute(
            """
            UPDATE users
            SET password_hash = ?, salt = ?
            WHERE username = ?
            """,
            (password_hash, salt, username)
        )

        con.execute(
            "DELETE FROM password_reset WHERE username = ?",
            (username,)
        )

    return True, "Password successfully reset."

# -------------------------
# RESET ADMIN PASSWORD
# -------------------------

def reset_admin_password(new_password):

    if len(new_password) < 10:
        raise ValueError(
            "Password must have at least 10 characters."
        )

    with connect() as con:

        admin = con.execute(
            "SELECT username FROM users WHERE username='admin'"
        ).fetchone()

        if admin:

            con.execute(
                """
                UPDATE users
                SET password_hash=?
                WHERE username='admin'
                """,
                (hash_password(new_password),)
            )

        else:

            con.execute(
                """
                INSERT INTO users
                (username, password_hash, role, student_id, email)
                VALUES ('admin', ?, 'admin', NULL, NULL)
                """,
                (hash_password(new_password),)
            )

    return True


# -------------------------
# CREATE USER
# -------------------------

def create_user(
    username,
    password,
    role,
    student_id=None,
    email=None
):

    username = (username or "").strip()
    email = (email or "").strip().lower() or None

    if not username:
        raise ValueError("Username is required.")

    if len(password) < 10:
        raise ValueError(
            "Password must have at least 10 characters."
        )

    if role not in ("admin", "teacher", "student"):
        raise ValueError("Invalid role.")

    if email and not re.fullmatch(
        r"[^@\s]+@[^@\s]+\.[^@\s]+",
        email
    ):
        raise ValueError("Invalid email address.")

    with connect() as con:

        existing = con.execute(
            "SELECT username FROM users WHERE username=?",
            (username,)
        ).fetchone()

        if existing:
            raise ValueError("Username already exists.")

        if email:

            email_exists = con.execute(
                "SELECT username FROM users WHERE email=?",
                (email,)
            ).fetchone()

            if email_exists:
                raise ValueError("Email is already registered.")

        if role == "student":

            if not student_id:
                raise ValueError("Student ID is required.")

            student = con.execute(
                "SELECT student_id FROM students WHERE student_id=?",
                (student_id,)
            ).fetchone()

            if not student:
                raise ValueError("Student is not registered.")

        con.execute(
            """
            INSERT INTO users
            (username, password_hash, role, student_id, email)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                username,
                hash_password(password),
                role,
                student_id,
                email
            )
        )

    return True


# -------------------------
# GET ALL USERS
# -------------------------

def list_users():

    with connect() as con:

        return con.execute(
            """
            SELECT username, role, student_id, email
            FROM users
            ORDER BY role, username
            """
        ).fetchall()


# -------------------------
# EMAIL MANAGEMENT
# -------------------------

def update_user_email(username, email):

    username = (username or "").strip()
    email = (email or "").strip().lower()

    if not re.fullmatch(
        r"[^@\s]+@[^@\s]+\.[^@\s]+",
        email
    ):
        raise ValueError("Invalid email address.")

    with connect() as con:

        user = con.execute(
            "SELECT username FROM users WHERE username=?",
            (username,)
        ).fetchone()

        if not user:
            raise ValueError("User not found.")

        duplicate = con.execute(
            """
            SELECT username FROM users
            WHERE email=? AND username<>?
            """,
            (email, username)
        ).fetchone()

        if duplicate:
            raise ValueError(
                "Email already linked to another account."
            )

        con.execute(
            "UPDATE users SET email=? WHERE username=?",
            (email, username)
        )

        con.execute(
            "DELETE FROM password_reset WHERE username=?",
            (username,)
        )

    return True


def get_user_by_email(email):

    email = (email or "").strip().lower()

    with connect() as con:

        return con.execute(
            """
            SELECT username, email, role
            FROM users
            WHERE email=?
            """,
            (email,)
        ).fetchone()


def get_user_email(username):

    with connect() as con:

        return con.execute(
            "SELECT email FROM users WHERE username=?",
            ((username or "").strip(),)
        ).fetchone()


# -------------------------
# GENERATE AND SAVE OTP
# -------------------------

def create_password_reset_otp(username, otp):

    username = (username or "").strip()
    otp = str(otp).strip()

    if not re.fullmatch(r"\d{6}", otp):
        raise ValueError("OTP must contain exactly 6 digits.")

    with connect() as con:

        user = con.execute(
            "SELECT username, email FROM users WHERE username=?",
            (username,)
        ).fetchone()

        if not user:
            raise ValueError("Account not found.")

        if not user["email"]:
            raise ValueError("No registered email found.")

        salt = secrets.token_hex(16)

        otp_hash = _hash_otp(otp, salt)

        now = datetime.now()

        expires = now + timedelta(
            minutes=OTP_VALID_MINUTES
        )

        con.execute(
            """
            INSERT INTO password_reset
            (
                username,
                otp_hash,
                otp_salt,
                expires_at,
                attempts,
                created_at
            )
            VALUES (?, ?, ?, ?, 0, ?)

            ON CONFLICT(username) DO UPDATE SET
                otp_hash=excluded.otp_hash,
                otp_salt=excluded.otp_salt,
                expires_at=excluded.expires_at,
                attempts=0,
                created_at=excluded.created_at
            """,
            (
                username,
                otp_hash,
                salt,
                expires.isoformat(),
                now.isoformat()
            )
        )

    return user["email"]


# -------------------------
# VERIFY OTP
# -------------------------

def verify_password_reset_otp(username, otp):

    username = (username or "").strip()
    otp = str(otp).strip()

    with connect() as con:

        row = con.execute(
            "SELECT * FROM password_reset WHERE username=?",
            (username,)
        ).fetchone()

        if not row:
            return False, "No active OTP. Request a new one."

        if datetime.now() > datetime.fromisoformat(
            row["expires_at"]
        ):

            con.execute(
                "DELETE FROM password_reset WHERE username=?",
                (username,)
            )

            return False, "OTP expired. Request a new one."

        if row["attempts"] >= MAX_OTP_ATTEMPTS:

            con.execute(
                "DELETE FROM password_reset WHERE username=?",
                (username,)
            )

            return False, "Too many attempts. Request a new OTP."

        actual = _hash_otp(otp, row["otp_salt"])

        if not secrets.compare_digest(
            actual,
            row["otp_hash"]
        ):

            attempts = row["attempts"] + 1

            con.execute(
                """
                UPDATE password_reset
                SET attempts=?
                WHERE username=?
                """,
                (attempts, username)
            )

            remaining = MAX_OTP_ATTEMPTS - attempts

            return False, (
                f"Incorrect OTP. Attempts remaining: {remaining}"
            )

        return True, "OTP verified successfully."


# -------------------------
# RESET PASSWORD USING OTP
# -------------------------

def reset_password_with_otp(
    username,
    otp,
    new_password
):

    username = (username or "").strip()

    if len(new_password) < 10:
        raise ValueError(
            "Password must have at least 10 characters."
        )

    with connect() as con:

        row = con.execute(
            "SELECT * FROM password_reset WHERE username=?",
            (username,)
        ).fetchone()

        if not row:
            return False, "No active OTP. Request a new one."

        if datetime.now() > datetime.fromisoformat(
            row["expires_at"]
        ):

            con.execute(
                "DELETE FROM password_reset WHERE username=?",
                (username,)
            )

            return False, "OTP expired."

        if row["attempts"] >= MAX_OTP_ATTEMPTS:

            con.execute(
                "DELETE FROM password_reset WHERE username=?",
                (username,)
            )

            return False, "Too many attempts."

        actual = _hash_otp(
            str(otp).strip(),
            row["otp_salt"]
        )

        if not secrets.compare_digest(
            actual,
            row["otp_hash"]
        ):

            attempts = row["attempts"] + 1

            con.execute(
                """
                UPDATE password_reset
                SET attempts=?
                WHERE username=?
                """,
                (attempts, username)
            )

            return False, "Incorrect OTP."

        con.execute(
            """
            UPDATE users
            SET password_hash=?
            WHERE username=?
            """,
            (hash_password(new_password), username)
        )

        # OTP can only be used once.
        con.execute(
            "DELETE FROM password_reset WHERE username=?",
            (username,)
        )

    return True, "Password reset successfully."


# -------------------------
# REGISTER STUDENT
# -------------------------

def add_student(student_id, name, folder_name):

    with connect() as con:

        existing = con.execute(
            "SELECT student_id FROM students WHERE student_id=?",
            (student_id,)
        ).fetchone()

        if existing:
            raise ValueError("Student ID already registered.")

        con.execute(
            """
            INSERT INTO students
            (student_id, name, folder_name, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (
                student_id,
                name,
                folder_name,
                datetime.now().isoformat()
            )
        )

    return True


# -------------------------
# GET ALL STUDENTS
# -------------------------

def list_students():

    with connect() as con:

        return con.execute(
            "SELECT * FROM students ORDER BY name"
        ).fetchall()


# -------------------------
# GET SINGLE STUDENT
# -------------------------

def get_student(student_id):

    with connect() as con:

        return con.execute(
            "SELECT * FROM students WHERE student_id=?",
            (student_id,)
        ).fetchone()


# -------------------------
# CREATE ATTENDANCE SESSION
# -------------------------

def create_session(
    subject,
    class_name,
    token,
    starts_at,
    ends_at,
    created_by
):

    if ends_at <= starts_at:
        raise ValueError("Invalid session time.")

    with connect() as con:

        cur = con.execute(
            """
            INSERT INTO sessions
            (
                subject,
                class_name,
                token,
                starts_at,
                ends_at,
                status,
                created_by,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, 'active', ?, ?)
            """,
            (
                subject,
                class_name,
                token,
                starts_at.isoformat(),
                ends_at.isoformat(),
                created_by,
                datetime.now().isoformat()
            )
        )

        return cur.lastrowid


# -------------------------
# GET ALL SESSIONS
# -------------------------

def get_sessions():

    with connect() as con:

        return con.execute(
            "SELECT * FROM sessions ORDER BY id DESC"
        ).fetchall()


# -------------------------
# GET SESSION BY QR TOKEN
# -------------------------

def get_session_by_token(token):

    with connect() as con:

        return con.execute(
            "SELECT * FROM sessions WHERE token=?",
            (token,)
        ).fetchone()


# -------------------------
# CLOSE SESSION
# -------------------------

def close_session(session_id):

    with connect() as con:

        con.execute(
            "UPDATE sessions SET status='closed' WHERE id=?",
            (session_id,)
        )


# -------------------------
# MARK ATTENDANCE
# -------------------------

def mark_attendance(
    student_id,
    session_id,
    method="face+qr"
):

    now = datetime.now()

    with connect() as con:

        session = con.execute(
            "SELECT * FROM sessions WHERE id=?",
            (session_id,)
        ).fetchone()

        if not session:
            return False, "Session not found."

        if session["status"] != "active":
            return False, "Session is not active."

        if (
            now < datetime.fromisoformat(session["starts_at"])
            or now > datetime.fromisoformat(session["ends_at"])
        ):
            return False, "Session time expired."

        student = con.execute(
            "SELECT student_id FROM students WHERE student_id=?",
            (student_id,)
        ).fetchone()

        if not student:
            return False, "Student not registered."

        try:

            con.execute(
                """
                INSERT INTO attendance
                (student_id, session_id, marked_at, method)
                VALUES (?, ?, ?, ?)
                """,
                (
                    student_id,
                    session_id,
                    now.isoformat(),
                    method
                )
            )

            return True, "Attendance marked successfully."

        except sqlite3.IntegrityError:

            return False, "Attendance already marked."


# -------------------------
# GET ATTENDANCE RECORDS
# -------------------------

def attendance_rows(session_id=None):

    query = """
    SELECT
        a.id,
        s.student_id,
        s.name,
        se.subject,
        se.class_name,
        se.id AS session_id,
        a.marked_at,
        a.method

    FROM attendance a

    JOIN students s
    ON a.student_id = s.student_id

    JOIN sessions se
    ON a.session_id = se.id
    """

    params = ()

    if session_id is not None:

        query += " WHERE se.id=?"
        params = (session_id,)

    with connect() as con:

        return con.execute(
            query,
            params
        ).fetchall()


# -------------------------
# STUDENT'S OWN ATTENDANCE
# -------------------------

def student_attendance(student_id):

    with connect() as con:

        return con.execute(
            """
            SELECT
                a.id,
                s.student_id,
                s.name,
                se.subject,
                se.class_name,
                a.marked_at,
                a.method

            FROM attendance a

            JOIN students s
                ON a.student_id = s.student_id

            JOIN sessions se
                ON a.session_id = se.id

            WHERE a.student_id=?

            ORDER BY a.marked_at DESC
            """,
            (student_id,)
        ).fetchall()


# -------------------------
# RUN DATABASE
# -------------------------

if __name__ == "__main__":

    init_db()

    print("Database created/migrated successfully!")