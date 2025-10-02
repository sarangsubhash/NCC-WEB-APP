import sqlite3
from flask import Flask, render_template, request, redirect, url_for, session
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "supersecretkey"  # change this in production


# ---------------- DB Connection ----------------
def get_db_connection():
    conn = sqlite3.connect("ncc.db")
    conn.row_factory = sqlite3.Row
    return conn


# ---------------- Create Tables ----------------
# # ---------------- Create Tables ----------------
def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()

    # Base cadets table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS cadets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        RollNo TEXT UNIQUE NOT NULL,
        Name TEXT NOT NULL,
        Year TEXT NOT NULL
    )
    """)

    # Ensure Department + Password exist
    cursor.execute("PRAGMA table_info(cadets)")
    cadet_columns = [col[1] for col in cursor.fetchall()]

    if "Department" not in cadet_columns:
        cursor.execute("ALTER TABLE cadets ADD COLUMN Department TEXT")

    if "Password" not in cadet_columns:
        cursor.execute("ALTER TABLE cadets ADD COLUMN Password TEXT")

    # Camps
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS camps (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        Name TEXT NOT NULL,
        Date TEXT NOT NULL,
        Location TEXT NOT NULL,
        Approved INTEGER DEFAULT 0
    )
    """)

    # Activities
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS activities (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        Title TEXT NOT NULL,
        Description TEXT NOT NULL,
        Date TEXT NOT NULL,
        Approved INTEGER DEFAULT 0
    )
    """)

    # Admins
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS admins (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        Username TEXT UNIQUE NOT NULL,
        Password TEXT NOT NULL
    )
    """)

    # Ensure default admin
    hashed_pw = generate_password_hash("admin123")
    cursor.execute("""
        INSERT INTO admins (Username, Password)
        VALUES (?, ?)
        ON CONFLICT(Username) DO UPDATE SET Password=excluded.Password
    """, ("admin", hashed_pw))

    conn.commit()
    conn.close()


# ---------------- Routes ----------------

@app.route("/")
def home():
    return render_template("index.html")


# -------- Cadet Register --------
@app.route("/cadet_register", methods=["GET", "POST"])
def cadet_register():
    if request.method == "POST":
        rollno = request.form["rollno"]
        name = request.form["name"]
        department = request.form["department"]
        year = request.form["year"]
        password = request.form["password"]

        hashed_password = generate_password_hash(password)

        conn = get_db_connection()
        cursor = conn.cursor()
        try:
            cursor.execute(
                "INSERT INTO cadets (RollNo, Name, Department, Year, Password) VALUES (?, ?, ?, ?, ?)",
                (rollno, name, department, year, hashed_password)
            )
            conn.commit()
        except sqlite3.IntegrityError:
            return "Roll No already registered!"
        finally:
            conn.close()

        return redirect(url_for("cadet_login"))
    return render_template("cadet_register.html")


# -------- Cadet Login --------
@app.route("/cadet_login", methods=["GET", "POST"])
def cadet_login():
    if request.method == "POST":
        roll = request.form["rollno"]
        password = request.form["password"]

        conn = get_db_connection()
        cursor = conn.cursor()
        cadet = cursor.execute("SELECT * FROM cadets WHERE RollNo=?", (roll,)).fetchone()
        conn.close()

        if cadet and check_password_hash(cadet["Password"], password):
            session["user"] = cadet["RollNo"]
            session["role"] = "cadet"
            return redirect(url_for("cadet_dashboard"))
        else:
            return "Invalid Roll No or Password!"
    return render_template("cadet_login.html")


@app.route("/cadet_dashboard")
def cadet_dashboard():
    if "role" in session and session["role"] == "cadet":
        return f"Welcome Cadet {session['user']}!"
    return redirect(url_for("cadet_login"))


# -------- Admin Login --------
@app.route("/admin_login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        conn = get_db_connection()
        cursor = conn.cursor()
        admin = cursor.execute("SELECT * FROM admins WHERE Username=?", (username,)).fetchone()
        conn.close()

        if admin and check_password_hash(admin["Password"], password):
            session["user"] = admin["Username"]
            session["role"] = "admin"
            return redirect(url_for("admin_dashboard"))
        else:
            return "Invalid Admin Credentials!"
    return render_template("admin_login.html")


@app.route("/admin_dashboard")
def admin_dashboard():
    if "role" in session and session["role"] == "admin":
        conn = get_db_connection()
        camps = conn.execute("SELECT * FROM camps WHERE Approved=0").fetchall()
        activities = conn.execute("SELECT * FROM activities WHERE Approved=0").fetchall()
        conn.close()
        return render_template("admin_dashboard.html", camps=camps, activities=activities)
    return redirect(url_for("admin_login"))


# -------- Approve Camp --------
@app.route("/admin/approve_camp/<int:id>")
def approve_camp(id):
    if "role" in session and session["role"] == "admin":
        conn = get_db_connection()
        conn.execute("UPDATE camps SET Approved=1 WHERE id=?", (id,))
        conn.commit()
        conn.close()
        return redirect(url_for("admin_dashboard"))
    return redirect(url_for("admin_login"))


# -------- Approve Activity --------
@app.route("/admin/approve_activity/<int:id>")
def approve_activity(id):
    if "role" in session and session["role"] == "admin":
        conn = get_db_connection()
        conn.execute("UPDATE activities SET Approved=1 WHERE id=?", (id,))
        conn.commit()
        conn.close()
        return redirect(url_for("admin_dashboard"))
    return redirect(url_for("admin_login"))


# -------- Logout --------
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


# ---------------- Run App ----------------
if __name__ == "__main__":
    init_db()  # ensure tables exist
    app.run(debug=True)


