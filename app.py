import streamlit as st
import sqlite3
import cv2
import face_recognition
import numpy as np
import pandas as pd
import os
import pickle
import hashlib
import secrets
import qrcode
import smtplib

from io import BytesIO
from email.message import EmailMessage
from datetime import datetime, date, timedelta
from urllib.parse import urlparse, parse_qs


# =====================================================
# CONFIGURATION
# =====================================================

st.set_page_config(
    page_title="Smart Attendance System",
    page_icon="🎓",
    layout="wide"
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
APP_BASE_URL = "http://192.168.1.38:8502"
DB_FILE = os.path.join(BASE_DIR, "attendance.db")
DATASET_DIR = os.path.join(BASE_DIR, "dataset")
MODEL_FILE = os.path.join(BASE_DIR, "face_model.pkl")

os.makedirs(DATASET_DIR, exist_ok=True)


# =====================================================
# DATABASE CONNECTION
# =====================================================

def connect_db():
    return sqlite3.connect(DB_FILE, check_same_thread=False)


# =====================================================
# PASSWORD HASHING
# =====================================================

def hash_password(password, salt=None):

    if salt is None:
        salt = secrets.token_hex(16)

    hashed = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt.encode(),
        250000
    ).hex()

    return salt, hashed


# =====================================================
# DATABASE INITIALIZATION AND MIGRATION
# =====================================================

def init_db():

    conn = connect_db()
    cur = conn.cursor()

    # USERS TABLE
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password_hash TEXT,
            salt TEXT,
            role TEXT DEFAULT 'teacher',
            student_id TEXT
        )
    """)

    # USERS MIGRATION
    cur.execute("PRAGMA table_info(users)")
    user_columns = {row[1] for row in cur.fetchall()}

    user_required = {
        "password_hash": "TEXT",
        "salt": "TEXT",
        "role": "TEXT DEFAULT 'teacher'",
        "student_id": "TEXT",
        "email": "TEXT"
    }

    for column, data_type in user_required.items():

        if column not in user_columns:

            cur.execute(
                f"ALTER TABLE users ADD COLUMN {column} {data_type}"
            )

    # PASSWORD RESET TABLE
    cur.execute("""
        CREATE TABLE IF NOT EXISTS password_reset (
            username TEXT PRIMARY KEY,
            otp_hash TEXT NOT NULL,
            otp_salt TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            attempts INTEGER DEFAULT 0,
            created_at TEXT NOT NULL,
            FOREIGN KEY(username) REFERENCES users(username) ON DELETE CASCADE
        )
    """)

    # STUDENTS TABLE
    cur.execute("""
        CREATE TABLE IF NOT EXISTS students (
            student_id TEXT PRIMARY KEY,
            name TEXT,
            folder_name TEXT
        )
    """)

    # SESSIONS TABLE
    cur.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            class_name TEXT NOT NULL DEFAULT 'General',
            subject TEXT,
            token TEXT UNIQUE,
            created_at TEXT,
            status TEXT
        )
    """)

    # SESSIONS MIGRATION
    cur.execute("PRAGMA table_info(sessions)")

    session_columns = {
        row[1] for row in cur.fetchall()
    }

    if "class_name" not in session_columns:

        cur.execute("""
            ALTER TABLE sessions
            ADD COLUMN class_name TEXT NOT NULL DEFAULT 'General'
        """)

    # SESSION TIME / OWNER MIGRATION
    session_required = {
        "starts_at": "TEXT",
        "ends_at": "TEXT",
        "created_by": "TEXT"
    }

    for column, data_type in session_required.items():

        if column not in session_columns:

            cur.execute(
                f"ALTER TABLE sessions ADD COLUMN {column} {data_type}"
            )

    # ATTENDANCE TABLE
    cur.execute("""
        CREATE TABLE IF NOT EXISTS attendance (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id TEXT,
            session_id INTEGER,
            attendance_date TEXT,
            attendance_time TEXT,
            status TEXT,
            UNIQUE(student_id, session_id)
        )
    """)

    # ATTENDANCE MIGRATION
    cur.execute("PRAGMA table_info(attendance)")

    attendance_columns = {
        row[1] for row in cur.fetchall()
    }

    attendance_required = {
        "student_id": "TEXT",
        "session_id": "INTEGER",
        "attendance_date": "TEXT",
        "attendance_time": "TEXT",
        "status": "TEXT"
    }

    for column, data_type in attendance_required.items():

        if column not in attendance_columns:

            cur.execute(
                f"ALTER TABLE attendance ADD COLUMN {column} {data_type}"
            )

    # CREATE DEFAULT ADMIN IF MISSING
    cur.execute("""
        SELECT password_hash, salt
        FROM users
        WHERE username = ?
    """, ("admin",))

    admin = cur.fetchone()

    if admin is None:

        salt, hashed = hash_password("ChangeMe123!")

        cur.execute("""
            INSERT INTO users
            (username, password_hash, salt, role)
            VALUES (?, ?, ?, ?)
        """, ("admin", hashed, salt, "admin"))

    elif not admin[0] or not admin[1]:

        salt, hashed = hash_password("ChangeMe123!")

        cur.execute("""
            UPDATE users
            SET password_hash = ?,
                salt = ?,
                role = 'admin'
            WHERE username = 'admin'
        """, (hashed, salt))

    conn.commit()

    cur.execute("PRAGMA table_info(attendance)")

    final_columns = [
        row[1] for row in cur.fetchall()
    ]

    print("DATABASE:", DB_FILE)
    print("ATTENDANCE COLUMNS:", final_columns)

    conn.close()


# =====================================================
# AUTHENTICATION
# =====================================================

def authenticate(username, password):

    conn = connect_db()
    cur = conn.cursor()

    cur.execute("""
        SELECT password_hash, salt, role, student_id
        FROM users
        WHERE username = ?
    """, (username,))

    result = cur.fetchone()
    conn.close()

    if not result:
        return None

    stored_hash, salt, role, student_id = result

    if not stored_hash or not salt:
        return None

    _, entered_hash = hash_password(password, salt)

    if entered_hash == stored_hash:

        return {
            "username": username,
            "role": role,
            "student_id": student_id
        }

    return None


# =====================================================
# PASSWORD RESET FUNCTIONS
# =====================================================

def create_password_reset(username, email):

    conn = connect_db()
    cur = conn.cursor()

    cur.execute(
        "SELECT username FROM users WHERE username = ? AND lower(email) = lower(?)",
        (username.strip(), email.strip())
    )

    user = cur.fetchone()

    if not user:
        conn.close()
        return False, "Username or registered email is incorrect."

    otp = str(secrets.randbelow(900000) + 100000)

    otp_salt, otp_hash = hash_password(otp)

    expires_at = (
        datetime.now() + timedelta(minutes=5)
    ).isoformat()

    cur.execute("""
        INSERT OR REPLACE INTO password_reset
        (username, otp_hash, otp_salt, expires_at, attempts, created_at)
        VALUES (?, ?, ?, ?, 0, ?)
    """, (
        username.strip(),
        otp_hash,
        otp_salt,
        expires_at,
        datetime.now().isoformat()
    ))

    conn.commit()
    conn.close()

    return True, otp

def reset_password_with_otp(username, otp, new_password):

    username = username.strip()
    otp = otp.strip()

    if not username:
        return False, "Username is required."

    if not otp:
        return False, "OTP is required."

    if len(new_password) < 8:
        return False, "Password must be at least 8 characters."

    conn = connect_db()
    cur = conn.cursor()

    try:

        # Find OTP record
        cur.execute("""
            SELECT otp_hash, otp_salt, expires_at, attempts
            FROM password_reset
            WHERE username = ?
        """, (username,))

        record = cur.fetchone()

        if not record:
            return False, "Please request a new OTP."

        otp_hash, otp_salt, expires_at, attempts = record

        # Maximum OTP attempts
        if attempts >= 5:

            cur.execute("""
                DELETE FROM password_reset
                WHERE username = ?
            """, (username,))

            conn.commit()

            return False, "Maximum attempts reached. Request a new OTP."

        # Check OTP expiry
        if datetime.now() > datetime.fromisoformat(expires_at):

            cur.execute("""
                DELETE FROM password_reset
                WHERE username = ?
            """, (username,))

            conn.commit()

            return False, "OTP expired. Request a new OTP."

        # Verify OTP
        _, entered_hash = hash_password(
            otp,
            otp_salt
        )

        if not secrets.compare_digest(
            entered_hash,
            otp_hash
        ):

            cur.execute("""
                UPDATE password_reset
                SET attempts = attempts + 1
                WHERE username = ?
            """, (username,))

            conn.commit()

            return False, "Incorrect OTP."

        # Generate new password hash
        new_salt, new_hash = hash_password(
            new_password
        )

        # Update password in database
        cur.execute("""
            UPDATE users
            SET password_hash = ?, salt = ?
            WHERE username = ?
        """, (
            new_hash,
            new_salt,
            username
        ))

        if cur.rowcount == 0:
            conn.rollback()
            return False, "User not found."

        # Delete used OTP
        cur.execute("""
            DELETE FROM password_reset
            WHERE username = ?
        """, (username,))

        conn.commit()

        return True, "Password reset successfully. You can now log in."

    except Exception as e:

        conn.rollback()

        return False, f"Password reset error: {str(e)}"

    finally:

        conn.close()


# =====================================================
# CREATE USER
# =====================================================
def create_user(username, password, role, student_id=None, email=None):

    username = username.strip()
    email = (email or "").strip()

    if not username:
        return False, "Username is required."

    if len(password) < 8:
        return False, "Password must be at least 8 characters."

    if not email or "@" not in email or "." not in email.split("@")[-1]:
        return False, "Please enter a valid email address."

    salt, hashed = hash_password(password)

    conn = connect_db()
    cur = conn.cursor()

    try:

        cur.execute("""
            INSERT INTO users
            (username, password_hash, salt, role, student_id, email)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (username, hashed, salt, role, student_id, email))

        conn.commit()

        return True, "User created successfully."

    except sqlite3.IntegrityError:

        return False, "Username already exists."

    finally:

        conn.close()


def update_user_email(username, email):

    username = username.strip()
    email = email.strip()

    if not username or "@" not in email or "." not in email.split("@")[-1]:
        return False, "Enter a valid username and email address."

    conn = connect_db()
    cur = conn.cursor()

    cur.execute(
        "UPDATE users SET email = ? WHERE username = ?",
        (email, username)
    )

    updated = cur.rowcount

    conn.commit()
    conn.close()

    if updated:
        return True, "Email updated successfully."

    return False, "User not found."


# =====================================================
# STUDENT FUNCTIONS
# =====================================================

def add_student(student_id, name):

    folder_path = os.path.join(DATASET_DIR, student_id)

    os.makedirs(folder_path, exist_ok=True)

    conn = connect_db()
    cur = conn.cursor()

    try:

        cur.execute("""
            INSERT INTO students
            (student_id, name, folder_name)
            VALUES (?, ?, ?)
        """, (student_id, name, student_id))

        conn.commit()

        return True

    except sqlite3.IntegrityError:

        return False

    finally:

        conn.close()


def get_students():

    conn = connect_db()

    df = pd.read_sql_query("""
        SELECT * FROM students
        ORDER BY name
    """, conn)

    conn.close()

    return df


def get_student(student_id):

    conn = connect_db()
    cur = conn.cursor()

    cur.execute("""
        SELECT student_id, name
        FROM students
        WHERE student_id = ?
    """, (student_id,))

    result = cur.fetchone()

    conn.close()

    return result


# =====================================================
# FACE RECOGNITION - TRAIN MODEL
# =====================================================

def train_model():

    encodings = []
    student_ids = []

    if not os.path.exists(DATASET_DIR):

        return False, "Dataset folder not found."

    for student_id in os.listdir(DATASET_DIR):

        student_path = os.path.join(
            DATASET_DIR,
            student_id
        )

        if not os.path.isdir(student_path):
            continue

        for filename in os.listdir(student_path):

            if not filename.lower().endswith(
                (".jpg", ".jpeg", ".png")
            ):
                continue

            image_path = os.path.join(
                student_path,
                filename
            )

            try:

                image = face_recognition.load_image_file(
                    image_path
                )

                face_encodings = face_recognition.face_encodings(
                    image
                )

                if len(face_encodings) == 1:

                    encodings.append(face_encodings[0])
                    student_ids.append(student_id)

            except Exception:
                continue

    if not encodings:

        return False, "No valid face images found."

    model = {
        "encodings": encodings,
        "student_ids": student_ids
    }

    with open(MODEL_FILE, "wb") as file:

        pickle.dump(model, file)

    return True, f"Model trained with {len(encodings)} face images."


# =====================================================
# LOAD MODEL
# =====================================================

def load_model():

    if not os.path.exists(MODEL_FILE):
        return None

    try:

        with open(MODEL_FILE, "rb") as file:
            return pickle.load(file)

    except Exception:

        return None


# =====================================================
# RECOGNIZE MULTIPLE FACES
# =====================================================

def recognize_faces(image, model):

    if model is None:
        return []

    rgb_image = cv2.cvtColor(
        image,
        cv2.COLOR_BGR2RGB
    )

    locations = face_recognition.face_locations(
        rgb_image
    )

    encodings = face_recognition.face_encodings(
        rgb_image,
        locations
    )

    results = []

    for encoding, location in zip(encodings, locations):

        distances = face_recognition.face_distance(
            model["encodings"],
            encoding
        )

        if len(distances) == 0:
            continue

        best_match = np.argmin(distances)

        if distances[best_match] < 0.50:

            student_id = model["student_ids"][best_match]

            results.append({
                "student_id": student_id,
                "location": location
            })

    return results


# =====================================================
# CREATE ATTENDANCE SESSION
# =====================================================

def create_session(class_name, subject):

    class_name = class_name.strip()
    subject = subject.strip()

    if not class_name or not subject:
        raise ValueError("Class name and subject are required.")

    token = secrets.token_urlsafe(12)

    conn = connect_db()

    try:

        cur = conn.cursor()

        cur.execute("""
            INSERT INTO sessions
            (
                class_name,
                subject,
                token,
                created_at,
                status
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            class_name,
            subject,
            token,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "Active"
        ))

        conn.commit()

        return token

    finally:

        conn.close()


# =====================================================
# GET SESSIONS
# =====================================================

def get_sessions():

    conn = connect_db()

    df = pd.read_sql_query("""
        SELECT * FROM sessions
        ORDER BY id DESC
    """, conn)

    conn.close()

    return df


# =====================================================
# SESSION LOOKUP BY QR TOKEN
# =====================================================

def get_session_by_token(token):

    token = (token or "").strip()

    if token.startswith("http://") or token.startswith("https://"):

        parsed = urlparse(token)

        token_values = parse_qs(parsed.query).get("token", [])

        token = token_values[0] if token_values else ""

    conn = connect_db()
    cur = conn.cursor()

    cur.execute("""
        SELECT id, class_name, subject, starts_at, ends_at, status
        FROM sessions
        WHERE token = ?
    """, (token,))

    row = cur.fetchone()

    conn.close()

    return row


# =====================================================
# MARK ATTENDANCE
# =====================================================

def mark_attendance(student_id, session_id):

    student = get_student(student_id)

    if not student:

        return False, "Student not registered."

    conn = connect_db()
    cur = conn.cursor()

    cur.execute("""
        SELECT status
        FROM sessions
        WHERE id = ?
    """, (session_id,))

    session = cur.fetchone()

    if not session or session[0] != "Active":

        conn.close()

        return False, "Session is not active."

    try:

        cur.execute("""
            INSERT INTO attendance
            (
                student_id,
                session_id,
                attendance_date,
                attendance_time,
                status
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            student_id,
            session_id,
            date.today().isoformat(),
            datetime.now().strftime("%H:%M:%S"),
            "Present"
        ))

        conn.commit()

        return True, "Attendance marked successfully."

    except sqlite3.IntegrityError:

        return False, "Attendance already marked."

    finally:

        conn.close()


# =====================================================
# GET ATTENDANCE
# =====================================================

def get_attendance():

    conn = connect_db()

    df = pd.read_sql_query("""
        SELECT
            attendance.student_id,
            students.name,
            sessions.class_name,
            sessions.subject,
            attendance.attendance_date,
            attendance.attendance_time,
            attendance.status

        FROM attendance

        JOIN students
        ON attendance.student_id = students.student_id

        JOIN sessions
        ON attendance.session_id = sessions.id

        ORDER BY attendance.id DESC
    """, conn)

    conn.close()

    return df


# =====================================================
# INITIALIZATION
# =====================================================

init_db()

if "user" not in st.session_state:

    st.session_state.user = None

if "page" not in st.session_state:

    st.session_state.page = "login"

if "face_model" not in st.session_state:

    st.session_state.face_model = load_model()


# =====================================================
# LOGIN PAGE
# =====================================================
# =====================================================
# INITIALIZATION
# =====================================================

init_db()

if "user" not in st.session_state:

    st.session_state.user = None

if "page" not in st.session_state:

    st.session_state.page = "login"

if "face_model" not in st.session_state:

    st.session_state.face_model = load_model()


# =====================================================
# LOGIN PAGE
# =====================================================

def login_page():

    st.title("🎓 Smart Attendance System")
    st.subheader("Login")

    username = st.text_input(
        "Username",
        key="login_username"
    )

    password = st.text_input(
        "Password",
        type="password",
        key="login_password"
    )

    if st.button("Login", use_container_width=True):

        user = authenticate(
            username.strip(),
            password
        )

        if user:

            st.session_state.user = user
            st.session_state.page = "login"

            st.success("Login successful!")
            st.rerun()

        else:

            st.error("Invalid username or password.")

    st.divider()

    if st.button("Forgot Password?", use_container_width=True):

        st.session_state.page = "forgot_password"
        st.rerun()


# =====================================================
# FORGOT PASSWORD PAGE
# =====================================================

def send_reset_otp_email(receiver_email, otp):

    stage = "Reading Gmail settings"

    try:
        email_address = st.secrets["EMAIL_ADDRESS"]
        app_password = st.secrets["EMAIL_APP_PASSWORD"]

        msg = EmailMessage()
        msg["Subject"] = "Smart Attendance - Password Reset OTP"
        msg["From"] = email_address
        msg["To"] = receiver_email

        msg.set_content(f"""
Your Smart Attendance System password reset OTP is:

{otp}

This OTP is valid for 5 minutes.

Do not share this OTP with anyone.
""")

        stage = "Connecting to Gmail"

        with smtplib.SMTP("smtp.gmail.com", 587, timeout=30) as smtp:
            stage = "Starting TLS"
            smtp.ehlo()
            smtp.starttls()
            smtp.ehlo()

            stage = "Gmail authentication"
            smtp.login(email_address, app_password)

            stage = "Sending OTP"
            smtp.send_message(msg)

        return True, "OTP email sent successfully."

    except Exception as e:
        return False, (
            f"Failed at: {stage} | "
            f"{type(e).__name__}: {str(e)}"
        )
    
        def forgot_password_page():
   
            st.title("🔐 Forgot Password")
   
            st.write(
               "Enter the username and email registered with your account."
       )
   
    username = st.text_input(
           "Username",
           key="reset_username_input"
       ).strip()
   
    email = st.text_input(
           "Registered Email",
           key="reset_email_input"
       ).strip()

    if st.button("Send OTP", use_container_width=True):

        if not username or not email:

            st.warning(
                "Enter both username and registered email."
            )

        else:

            ok, result = create_password_reset(
                username,
                email
            )

            if not ok:

                st.error(result)

            else:

                sent, message = send_reset_otp_email(
                    email,
                    result
                )

                if sent:

                    st.session_state.reset_username = username

                    st.success(message)

                else:

                    # Remove OTP if email delivery fails.
                    conn = connect_db()

                    conn.execute(
                        "DELETE FROM password_reset WHERE username = ?",
                        (username,)
                    )

                    conn.commit()
                    conn.close()

                    st.error(message)

    st.divider()

    st.subheader(
        "Verify OTP and set a new password"
    )

    otp = st.text_input(
        "6-digit OTP",
        max_chars=6,
        key="reset_otp"
    )

    new_password = st.text_input(
        "New Password",
        type="password",
        key="reset_new_password"
    )

    confirm_password = st.text_input(
        "Confirm New Password",
        type="password",
        key="reset_confirm_password"
    )

    if st.button(
        "Reset Password",
        use_container_width=True
    ):

        reset_username = st.session_state.get(
            "reset_username"
        )

        if not reset_username:

            st.error(
                "First request an OTP using your registered email."
            )

        elif not otp or not new_password or not confirm_password:

            st.warning(
                "Fill OTP and both password fields."
            )

        elif new_password != confirm_password:

            st.error(
                "New password and confirmation do not match."
            )

        else:

            ok, message = reset_password_with_otp(
                reset_username,
                otp,
                new_password
            )

            if ok:

                st.success(message)

                st.session_state.page = "login"

                st.session_state.pop(
                    "reset_username",
                    None
                )

                st.rerun()

            else:

                st.error(message)

    if st.button("Back to Login"):

        st.session_state.page = "login"

        st.session_state.pop(
            "reset_username",
            None
        )

        st.rerun()


# =====================================================
# DASHBOARD
# =====================================================

def dashboard():

    st.title("📊 Dashboard")

    students = get_students()
    attendance = get_attendance()
    sessions = get_sessions()

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Total Students",
        len(students)
    )

    col2.metric(
        "Attendance Records",
        len(attendance)
    )

    col3.metric(
        "Total Sessions",
        len(sessions)
    )

    st.subheader("Recent Attendance")

    st.dataframe(
        attendance.head(10),
        use_container_width=True
    )


# =====================================================
# CREATE USER PAGE
# =====================================================

def create_user_page():

    st.title("👤 Create User")

    username = st.text_input("New Username")

    email = st.text_input("Registered Email")

    password = st.text_input(
        "New Password",
        type="password"
    )

    role = st.selectbox(
        "Select Role",
        ["admin", "teacher", "student"]
    )

    student_id = None

    if role == "student":

        students = get_students()

        if not students.empty:

            student_id = st.selectbox(
                "Select Student",
                students["student_id"].tolist()
            )

        else:

            st.warning(
                "Register a student first."
            )

    if st.button("Create Account"):

        if not username or not password or not email:

            st.error(
                "Enter username, email and password."
            )

        elif role == "student" and not student_id:

            st.error(
                "Select a registered student."
            )

        else:

            success, message = create_user(
                username,
                password,
                role,
                student_id,
                email
            )

            if success:

                st.success(message)

            else:

                st.error(message)

    st.divider()

    st.subheader(
        "Add or update email for an existing account"
    )

    existing_username = st.text_input(
        "Existing Username",
        key="existing_email_username"
    )

    existing_email = st.text_input(
        "New Registered Email",
        key="existing_email_value"
    )

    if st.button("Update Existing User Email"):

        success, message = update_user_email(
            existing_username,
            existing_email
        )

        if success:

            st.success(message)

        else:

            st.error(message)


# =====================================================
# REGISTER STUDENT PAGE
# =====================================================

def register_student():

    st.title("🧑‍🎓 Register Student")

    student_id = st.text_input("Student ID")

    name = st.text_input("Student Name")

    image = st.camera_input(
        "Capture Student Face"
    )

    if st.button("Register Student"):

        if not student_id or not name or image is None:

            st.error(
                "Please fill all fields and capture a photo."
            )

        else:

            rgb = face_recognition.load_image_file(
                image
            )

            encodings = face_recognition.face_encodings(
                rgb
            )

            if len(encodings) != 1:

                st.error(
                    "Photo must contain exactly one clear face."
                )

            else:

                success = add_student(
                    student_id,
                    name
                )

                if success:

                    folder = os.path.join(
                        DATASET_DIR,
                        student_id
                    )

                    image_path = os.path.join(
                        folder,
                        "face_1.jpg"
                    )

                    with open(image_path, "wb") as file:

                        file.write(image.getvalue())

                    st.success(
                        "Student registered successfully!"
                    )

                    st.info(
                        "Now go to Train Model."
                    )

                else:

                    st.error(
                        "Student ID already exists."
                    )


# =====================================================
# TRAIN MODEL PAGE
# =====================================================

def train_model_page():

    st.title("🧠 Train Face Recognition Model")

    st.write(
        "Train the model after registering students."
    )

    if st.button(
        "Train Model",
        use_container_width=True
    ):

        with st.spinner("Training model..."):

            success, message = train_model()

            if success:

                st.session_state.face_model = load_model()

                st.success(message)

            else:

                st.error(message)


# =====================================================
# CREATE SESSION PAGE
# =====================================================
# =====================================================
# CREATE SESSION WITH DATE AND TIME
# =====================================================

def create_session(
    class_name,
    subject,
    starts_at=None,
    ends_at=None,
    created_by=None
):

    token = secrets.token_urlsafe(16)

    conn = connect_db()
    cur = conn.cursor()

    try:

        cur.execute("""
            INSERT INTO sessions
            (
                class_name,
                subject,
                token,
                created_at,
                status,
                starts_at,
                ends_at,
                created_by
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            class_name,
            subject,
            token,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "Active",
            starts_at.isoformat() if starts_at else None,
            ends_at.isoformat() if ends_at else None,
            created_by
        ))

        conn.commit()

        return token

    finally:
        conn.close()


# =====================================================
# CREATE SESSION PAGE
# =====================================================

def create_session_page():

    st.title("📅 Create Attendance Session")

    class_name = st.text_input("Class Name")
    subject = st.text_input("Subject")

    col1, col2 = st.columns(2)

    with col1:
        start_date = st.date_input(
            "Start Date",
            value=date.today()
        )

        start_time = st.time_input(
            "Start Time"
        )

    with col2:
        end_date = st.date_input(
            "End Date",
            value=date.today()
        )

        end_time = st.time_input(
            "End Time"
        )

    if st.button("Create Session"):

        if not class_name or not subject:

            st.error("Enter class name and subject.")

        else:

            starts_at = datetime.combine(
                start_date,
                start_time
            )

            ends_at = datetime.combine(
                end_date,
                end_time
            )

            if ends_at <= starts_at:

                st.error(
                    "End date and time must be after start date and time."
                )

            else:

                token = create_session(
                    class_name,
                    subject,
                    starts_at,
                    ends_at,
                    st.session_state.user["username"]
                )

                qr_data = f"{APP_BASE_URL}/?token={token}"

                qr = qrcode.make(qr_data)

                buffer = BytesIO()
                qr.save(buffer, format="PNG")

                st.success("Session created successfully!")

                st.subheader("Session QR Code")

                st.image(
                    buffer.getvalue(),
                    width=250
                )

                st.code(qr_data)

                st.download_button(
                    "Download QR Code",
                    data=buffer.getvalue(),
                    file_name="attendance_qr.png",
                    mime="image/png"
                )


# =====================================================
# MARK ATTENDANCE PAGE
# =====================================================

def mark_attendance_page():

    st.title("📸 Live Face Attendance")

    model = st.session_state.get("face_model")

    if model is None:

        st.error(
            "Face model not found. Please train the model first."
        )

        return

    sessions = get_sessions()

    if sessions.empty:

        st.warning("No attendance sessions available.")
        return

    active_sessions = sessions[
        sessions["status"] == "Active"
    ]

    if active_sessions.empty:

        st.warning("No active sessions available.")
        return

    session_options = {
        f"{row['class_name']} - {row['subject']} (ID: {row['id']})": row["id"]
        for _, row in active_sessions.iterrows()
    }

    selected_session = st.selectbox(
        "Select Session",
        list(session_options.keys())
    )

    session_id = session_options[selected_session]

    camera_image = st.camera_input(
        "Capture Classroom Image"
    )

    if camera_image is not None:

        image_bytes = np.asarray(
            bytearray(camera_image.getvalue()),
            dtype=np.uint8
        )

        frame = cv2.imdecode(
            image_bytes,
            cv2.IMREAD_COLOR
        )

        if frame is None:

            st.error("Could not read camera image.")
            return

        results = recognize_faces(
            frame,
            model
        )

        if not results:

            st.warning("No registered faces recognized.")

        else:

            marked = []
            already_marked = []
            unknown = []

            for result in results:

                student_id = result["student_id"]

                success, message = mark_attendance(
                    student_id,
                    session_id
                )

                if success:

                    marked.append(student_id)

                elif "already marked" in message.lower():

                    already_marked.append(student_id)

                else:

                    unknown.append(student_id)

            if marked:

                st.success(
                    "Attendance marked: " + ", ".join(marked)
                )

            if already_marked:

                st.info(
                    "Already marked: " + ", ".join(already_marked)
                )

            if unknown:

                st.warning(
                    "Not marked: " + ", ".join(unknown)
                )


# =====================================================
# STUDENT QR SCAN PAGE
# =====================================================

def student_scan_page():

    st.title("📱 Student Attendance Scan")

    token = st.query_params.get("token", "")

    if not token:

        token = st.text_input(
            "Enter or scan session token"
        )

    if not token:

        st.info(
            "Scan the teacher's QR code to continue."
        )

        return

    session = get_session_by_token(token)

    if not session:

        st.error("Invalid session QR code.")
        return

    session_id = session[0]
    class_name = session[1]
    subject = session[2]

    st.success("Valid attendance session found.")

    st.write("Class:", class_name)
    st.write("Subject:", subject)

    st.info(
        "Face recognition will verify your identity."
    )

    model = st.session_state.get("face_model")

    if model is None:

        st.error("Face recognition model is not available.")
        return

    camera_image = st.camera_input(
        "Capture Your Face"
    )

    if camera_image is not None:

        image_bytes = np.asarray(
            bytearray(camera_image.getvalue()),
            dtype=np.uint8
        )

        frame = cv2.imdecode(
            image_bytes,
            cv2.IMREAD_COLOR
        )

        if frame is None:

            st.error("Could not read camera image.")
            return

        results = recognize_faces(
            frame,
            model
        )

        if len(results) != 1:

            st.error(
                "Please ensure exactly one registered face is visible."
            )

            return

        student_id = results[0]["student_id"]

        success, message = mark_attendance(
            student_id,
            session_id
        )

        if success:

            st.success(message)

        else:

            st.warning(message)


# =====================================================
# STUDENT RECORDS PAGE
# =====================================================
# =====================================================
# STUDENT RECORDS PAGE
# =====================================================

def student_records():

    st.title("📋 Student Records")

    students = get_students()

    st.subheader("Registered Students")

    st.dataframe(
        students,
        use_container_width=True
    )

    st.subheader("Attendance Records")

    attendance = get_attendance()

    st.dataframe(
        attendance,
        use_container_width=True
    )

    if not attendance.empty:

        # CSV DOWNLOAD
        csv_data = attendance.to_csv(
            index=False
        ).encode("utf-8")

        st.download_button(
            "⬇️ Download CSV",
            data=csv_data,
            file_name="attendance_report.csv",
            mime="text/csv"
        )

        # EXCEL DOWNLOAD
        excel_buffer = BytesIO()

        with pd.ExcelWriter(
            excel_buffer,
            engine="openpyxl"
        ) as writer:

            attendance.to_excel(
                writer,
                index=False,
                sheet_name="Attendance"
            )

            students.to_excel(
                writer,
                index=False,
                sheet_name="Students"
            )

        st.download_button(
            "⬇️ Download Excel",
            data=excel_buffer.getvalue(),
            file_name="attendance_report.xlsx",
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        )


# =====================================================
# MY ATTENDANCE PAGE
# =====================================================

def my_attendance():

    st.title("📅 My Attendance")

    student_id = st.session_state.user.get(
        "student_id"
    )

    if not student_id:

        st.warning(
            "This account is not linked to a student."
        )

        return

    attendance = get_attendance()

    my_data = attendance[
        attendance["student_id"] == student_id
    ]

    st.dataframe(
        my_data,
        use_container_width=True
    )

    st.metric(
        "Total Present",
        len(my_data)
    )


# =====================================================
# MAIN APPLICATION
# =====================================================

def main():

    if st.session_state.user is None:

        if st.session_state.get("page") == "forgot_password":
            forgot_password_page()

        else:
            login_page()

        return

    user = st.session_state.user

    role = user["role"]

    st.sidebar.title(
        "🎓 Smart Attendance"
    )

    st.sidebar.write(
        f"Welcome, {user['username']}"
    )

    # ADMIN NAVIGATION
    if role == "admin":

        pages = [
            "Dashboard",
            "Create User",
            "Register Student",
            "Train Model",
            "Create Session",
            "Mark Attendance",
            "Student Records"
        ]

    # TEACHER NAVIGATION
    elif role == "teacher":

        pages = [
            "Dashboard",
            "Register Student",
            "Train Model",
            "Create Session",
            "Mark Attendance",
            "Student Records"
        ]

    # STUDENT NAVIGATION
    else:

        pages = [
            "Scan QR + Face",
            "My Attendance"
        ]

    page = st.sidebar.radio(
        "Navigation",
        pages
    )

    if st.sidebar.button("Logout"):

        st.session_state.user = None

        st.session_state.page = "login"

        st.session_state.pop(
            "reset_username",
            None
        )

        st.rerun()

    # PAGE ROUTING
    if page == "Dashboard":

        dashboard()

    elif page == "Create User":

        create_user_page()

    elif page == "Register Student":

        register_student()

    elif page == "Train Model":

        train_model_page()

    elif page == "Create Session":

        create_session_page()

    elif page == "Mark Attendance":

        mark_attendance_page()

    elif page == "Student Records":

        student_records()

    elif page == "Scan QR + Face":

        student_scan_page()

    elif page == "My Attendance":

        my_attendance()


# =====================================================
# RUN APPLICATION
# =====================================================

if __name__ == "__main__":

    main()