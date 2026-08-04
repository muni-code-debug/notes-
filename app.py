from datetime import datetime
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, flash, session
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "users.db")

app = Flask(__name__)
app.secret_key = "replace-with-a-secure-random-key"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                content TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
            """
        )
        conn.commit()


def login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped_view


def now_iso():
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")


with app.app_context():
    init_db()


@app.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("notes"))
    return redirect(url_for("login"))


@app.route("/notes")
@login_required
def notes():
    user_id = session["user_id"]
    selected_id = request.args.get("selected", type=int)
    action = request.args.get("action", "")

    with get_db_connection() as conn:
        notes = conn.execute(
            "SELECT * FROM notes WHERE user_id = ? ORDER BY updated_at DESC",
            (user_id,),
        ).fetchall()

    selected_note = None
    if selected_id is not None:
        with get_db_connection() as conn:
            selected_note = conn.execute(
                "SELECT * FROM notes WHERE id = ? AND user_id = ?",
                (selected_id, user_id),
            ).fetchone()

    if selected_note is None and notes:
        selected_note = notes[0]

    return render_template(
        "notes.html",
        notes=notes,
        username=session.get("username"),
        selected_note=selected_note,
        action=action,
    )


@app.route("/notes/add", methods=["GET"])
@login_required
def new_note():
    user_id = session["user_id"]
    with get_db_connection() as conn:
        notes = conn.execute(
            "SELECT * FROM notes WHERE user_id = ? ORDER BY updated_at DESC",
            (user_id,),
        ).fetchall()

    return render_template("add_note.html", username=session.get("username"), notes=notes)


@app.route("/notes/add", methods=["POST"])
@login_required
def add_note():
    title = request.form.get("title", "").strip()
    content = request.form.get("content", "").strip()

    if not title or not content:
        flash("Title and content are required.", "error")
        return redirect(url_for("notes"))

    timestamp = now_iso()
    with get_db_connection() as conn:
        conn.execute(
            "INSERT INTO notes (user_id, title, content, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
            (session["user_id"], title, content, timestamp, timestamp),
        )
        conn.commit()

    flash("Note added successfully.", "success")
    return redirect(url_for("notes"))


@app.route("/notes/<int:note_id>/edit", methods=["POST"])
@login_required
def edit_note(note_id):
    user_id = session["user_id"]
    title = request.form.get("title", "").strip()
    content = request.form.get("content", "").strip()

    if not title or not content:
        flash("Title and content are required.", "error")
        return redirect(url_for("notes", selected=note_id, action="edit"))

    with get_db_connection() as conn:
        updated = conn.execute(
            "UPDATE notes SET title = ?, content = ?, updated_at = ? WHERE id = ? AND user_id = ?",
            (title, content, now_iso(), note_id, user_id),
        )
        conn.commit()

    if updated.rowcount == 0:
        flash("Note not found or you do not have permission.", "error")
        return redirect(url_for("notes"))

    flash("Note updated successfully.", "success")
    return redirect(url_for("notes", selected=note_id, action="view"))


@app.route("/notes/<int:note_id>/delete", methods=["POST"])
@login_required
def delete_note(note_id):
    user_id = session["user_id"]
    with get_db_connection() as conn:
        conn.execute(
            "DELETE FROM notes WHERE id = ? AND user_id = ?",
            (note_id, user_id),
        )
        conn.commit()

    flash("Note deleted successfully.", "success")
    return redirect(url_for("notes"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not username or not password:
            flash("Username and password are required.", "error")
            return render_template("register.html", username=username)

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return render_template("register.html", username=username)

        password_hash = generate_password_hash(password)

        try:
            with get_db_connection() as conn:
                conn.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, password_hash),
                )
                conn.commit()
        except sqlite3.IntegrityError:
            flash("Username already exists.", "error")
            return render_template("register.html", username=username)

        flash("Registration successful. Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Username and password are required.", "error")
            return render_template("login.html", username=username)

        with get_db_connection() as conn:
            user = conn.execute(
                "SELECT * FROM users WHERE username = ?",
                (username,),
            ).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            flash("Logged in successfully.", "success")
            return redirect(url_for("notes"))

        flash("Invalid username or password.", "error")
        return render_template("login.html", username=username)

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


import os

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)