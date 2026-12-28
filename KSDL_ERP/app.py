import hmac
import os
import secrets
import sqlite3
from functools import wraps
from pathlib import Path

from flask import Flask, abort, g, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("KSDL_SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

DB_PATH = Path(__file__).with_name("ksdl_erp.db")


def get_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    return db


def init_db():
    with get_db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user'
                    CHECK (role IN ('admin', 'user')),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS materials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                category TEXT NOT NULL,
                unit TEXT NOT NULL,
                quantity REAL NOT NULL DEFAULT 0,
                min_stock REAL NOT NULL DEFAULT 0
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS transactions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                material_id INTEGER NOT NULL,
                material_name TEXT NOT NULL,
                transaction_type TEXT NOT NULL,
                quantity REAL NOT NULL,
                note TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        count = db.execute("SELECT COUNT(*) FROM materials").fetchone()[0]
        if count == 0:
            samples = [
                ("Sandalwood Oil", "Raw Material", "litre", 120, 30),
                ("Soap Base", "Raw Material", "kg", 500, 100),
                ("Fragrance", "Raw Material", "litre", 75, 20),
                ("Packaging Material", "Packaging", "pcs", 1800, 400),
                ("Colouring Agent", "Raw Material", "kg", 45, 10),
                ("Cartons", "Packaging", "pcs", 900, 200),
            ]
            db.executemany("""
                INSERT INTO materials
                (name, category, unit, quantity, min_stock)
                VALUES (?, ?, ?, ?, ?)
            """, samples)


init_db()


def csrf_token():
    token = session.get("_csrf_token")
    if token is None:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


@app.context_processor
def inject_csrf_token():
    return {"csrf_token": csrf_token}


@app.before_request
def protect_state_changes():
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        supplied = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
        expected = session.get("_csrf_token", "")
        if not expected or not hmac.compare_digest(supplied, expected):
            if request.path.startswith("/api/"):
                return jsonify(error="Invalid or missing CSRF token."), 400
            abort(400, description="Invalid or missing CSRF token.")


def current_user():
    user_id = session.get("user_id")
    if user_id is None:
        return None
    with get_db() as db:
        row = db.execute(
            "SELECT id, username, email, role FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    if row is None:
        session.clear()
        return None
    return dict(row)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if user is None:
            if request.path.startswith("/api/"):
                return jsonify(error="Authentication required."), 401
            return redirect(url_for("login"))
        g.user = user
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if g.user["role"] != "admin":
            return jsonify(error="Administrator access required."), 403
        return view(*args, **kwargs)

    return wrapped


def admin_exists():
    with get_db() as db:
        return db.execute(
            "SELECT 1 FROM users WHERE role = 'admin' LIMIT 1"
        ).fetchone() is not None


def create_account(username, email, password, role):
    with get_db() as db:
        cursor = db.execute("""
            INSERT INTO users (username, email, password_hash, role)
            VALUES (?, ?, ?, ?)
        """, (username, email, generate_password_hash(password), role))
        return cursor.lastrowid


def create_initial_admin(username, email, password):
    with get_db() as db:
        db.execute("BEGIN IMMEDIATE")
        exists = db.execute(
            "SELECT 1 FROM users WHERE role = 'admin' LIMIT 1"
        ).fetchone()
        if exists is not None:
            return None
        cursor = db.execute("""
            INSERT INTO users (username, email, password_hash, role)
            VALUES (?, ?, ?, 'admin')
        """, (username, email, generate_password_hash(password)))
        return cursor.lastrowid


@app.route("/")
def home():
    if not admin_exists():
        return redirect(url_for("setup"))
    user = current_user()
    if user is None:
        return redirect(url_for("login"))
    return render_template("index.html", user=user)


@app.route("/setup", methods=["GET", "POST"])
def setup():
    if admin_exists():
        return redirect(url_for("login"))

    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirmation = request.form.get("confirm_password", "")

        if not username or len(username) > 80 or "@" not in email:
            error = "Enter a name and a valid email address."
        elif len(password) < 8:
            error = "Password must be at least 8 characters."
        elif password != confirmation:
            error = "Passwords do not match."
        else:
            try:
                user_id = create_initial_admin(username, email, password)
            except sqlite3.IntegrityError:
                error = "That email address is already registered."
            else:
                if user_id is None:
                    return redirect(url_for("login"))
                session.clear()
                session["user_id"] = user_id
                return redirect(url_for("home"))
    return render_template("auth.html", mode="setup", error=error)


@app.route("/register", methods=["GET", "POST"])
def register():
    if not admin_exists():
        return redirect(url_for("setup"))

    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirmation = request.form.get("confirm_password", "")

        if not username or len(username) > 80 or "@" not in email:
            error = "Enter a name and a valid email address."
        elif len(password) < 8:
            error = "Password must be at least 8 characters."
        elif password != confirmation:
            error = "Passwords do not match."
        else:
            try:
                create_account(username, email, password, "user")
            except sqlite3.IntegrityError:
                error = "That email address is already registered."
            else:
                return render_template(
                    "auth.html",
                    mode="login",
                    error=None,
                    success="Account created. You can now sign in.",
                )
    return render_template("auth.html", mode="register", error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    if not admin_exists():
        return redirect(url_for("setup"))
    error = None
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        with get_db() as db:
            user = db.execute(
                "SELECT id, password_hash FROM users WHERE email = ?",
                (email,),
            ).fetchone()
        if user is None or not check_password_hash(user["password_hash"], password):
            error = "Email or password is incorrect."
        else:
            session.clear()
            session["user_id"] = user["id"]
            return redirect(url_for("home"))
    return render_template("auth.html", mode="login", error=error)


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/api/dashboard")
@login_required
def dashboard():
    with get_db() as db:
        total_items = db.execute("SELECT COUNT(*) FROM materials").fetchone()[0]
        total_stock = db.execute(
            "SELECT COALESCE(SUM(quantity), 0) FROM materials"
        ).fetchone()[0]
        low_stock = db.execute("""
            SELECT COUNT(*) FROM materials
            WHERE quantity <= min_stock
        """).fetchone()[0]
    return jsonify({
        "total_items": total_items,
        "total_stock": round(total_stock, 2),
        "low_stock": low_stock,
    })


@app.route("/api/materials")
@login_required
def get_materials():
    search = request.args.get("search", "").strip()
    with get_db() as db:
        rows = db.execute("""
            SELECT * FROM materials
            WHERE name LIKE ? OR category LIKE ?
            ORDER BY id DESC
        """, (f"%{search}%", f"%{search}%")).fetchall()
    return jsonify([dict(row) for row in rows])


@app.route("/api/materials", methods=["POST"])
@admin_required
def add_material():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip()
    category = str(data.get("category", "Raw Material")).strip()
    unit = str(data.get("unit", "kg")).strip()
    try:
        quantity = float(data.get("quantity", 0))
        min_stock = float(data.get("min_stock", 0))
    except (ValueError, TypeError):
        return jsonify(error="Enter valid stock quantities."), 400
    if not name or not category or not unit:
        return jsonify(error="All required fields must be filled."), 400
    if quantity < 0 or min_stock < 0:
        return jsonify(error="Stock cannot be negative."), 400

    try:
        with get_db() as db:
            cursor = db.execute("""
                INSERT INTO materials
                (name, category, unit, quantity, min_stock)
                VALUES (?, ?, ?, ?, ?)
            """, (name, category, unit, quantity, min_stock))
            material_id = cursor.lastrowid
            if quantity > 0:
                db.execute("""
                    INSERT INTO transactions
                    (material_id, material_name, transaction_type, quantity, note)
                    VALUES (?, ?, 'IN', ?, 'Opening stock')
                """, (material_id, name, quantity))
        return jsonify(message="Material added successfully.")
    except sqlite3.IntegrityError:
        return jsonify(error="Material already exists."), 409


@app.route("/api/stock", methods=["POST"])
@admin_required
def update_stock():
    data = request.get_json(silent=True) or {}
    try:
        material_id = int(data.get("material_id"))
        quantity = float(data.get("quantity"))
    except (ValueError, TypeError):
        return jsonify(error="Enter a valid material and quantity."), 400

    transaction_type = str(data.get("type", "")).upper()
    note = str(data.get("note", "")).strip()
    if transaction_type not in ("IN", "OUT"):
        return jsonify(error="Invalid stock transaction type."), 400
    if quantity <= 0:
        return jsonify(error="Quantity must be greater than zero."), 400

    with get_db() as db:
        db.execute("BEGIN IMMEDIATE")
        material = db.execute(
            "SELECT * FROM materials WHERE id = ?", (material_id,)
        ).fetchone()
        if material is None:
            return jsonify(error="Material not found."), 404
        new_quantity = (
            material["quantity"] + quantity
            if transaction_type == "IN"
            else material["quantity"] - quantity
        )
        if new_quantity < 0:
            return jsonify(
                error=f"Insufficient stock. Available: {material['quantity']}"
            ), 400
        db.execute(
            "UPDATE materials SET quantity = ? WHERE id = ?",
            (new_quantity, material_id),
        )
        db.execute("""
            INSERT INTO transactions
            (material_id, material_name, transaction_type, quantity, note)
            VALUES (?, ?, ?, ?, ?)
        """, (
            material_id, material["name"], transaction_type, quantity, note
        ))
    return jsonify(message="Stock updated successfully.")


@app.route("/api/materials/<int:material_id>", methods=["DELETE"])
@admin_required
def delete_material(material_id):
    with get_db() as db:
        material = db.execute(
            "SELECT id FROM materials WHERE id = ?", (material_id,)
        ).fetchone()
        if material is None:
            return jsonify(error="Material not found."), 404
        db.execute("DELETE FROM transactions WHERE material_id = ?", (material_id,))
        db.execute("DELETE FROM materials WHERE id = ?", (material_id,))
    return jsonify(message="Material deleted successfully.")


@app.route("/api/transactions")
@login_required
def get_transactions():
    with get_db() as db:
        rows = db.execute(
            "SELECT * FROM transactions ORDER BY id DESC LIMIT 100"
        ).fetchall()
    return jsonify([dict(row) for row in rows])


@app.route("/api/users")
@admin_required
def get_users():
    with get_db() as db:
        rows = db.execute("""
            SELECT id, username, email, role, created_at
            FROM users ORDER BY id
        """).fetchall()
    return jsonify([dict(row) for row in rows])


@app.route("/api/users/<int:user_id>/role", methods=["PATCH"])
@admin_required
def update_user_role(user_id):
    data = request.get_json(silent=True) or {}
    role = str(data.get("role", ""))
    if role not in {"admin", "user"}:
        return jsonify(error="Choose a valid user role."), 400

    with get_db() as db:
        db.execute("BEGIN IMMEDIATE")
        user = db.execute(
            "SELECT id, role FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if user is None:
            return jsonify(error="User not found."), 404
        if user["role"] == "admin" and role == "user":
            if user_id == g.user["id"]:
                return jsonify(error="You cannot remove your own administrator access."), 400
            admin_count = db.execute(
                "SELECT COUNT(*) FROM users WHERE role = 'admin'"
            ).fetchone()[0]
            if admin_count <= 1:
                return jsonify(error="At least one administrator must remain."), 400
        db.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
    return jsonify(message="User role updated successfully.")


if __name__ == "__main__":
    init_db()
    app.run(debug=False)
