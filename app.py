from flask import Flask, render_template, request, redirect, session
import sqlite3
import bcrypt

app = Flask(__name__)
app.secret_key = "secretkey"


def init_db():
    # Store bcrypt hashes as BLOB to avoid TEXT/bytes coercion issues
    conn = sqlite3.connect("users.db")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password BLOB NOT NULL
        )
        """
    )
    conn.close()


init_db()


@app.route("/")
def home():
    if "user" in session:
        return f"Welcome {session['user']}! <br><a href='/logout'>Logout</a>"
    return redirect("/login")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        # Input Validation
        if not username or not password:
            return "Fields cannot be empty"

        # Hash Password (bcrypt returns bytes)
        hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())

        conn = sqlite3.connect("users.db")
        cur = conn.cursor()
        try:
            cur.execute(
                "INSERT INTO users (username, password) VALUES (?, ?)",
                (username, hashed),
            )
            conn.commit()
        except sqlite3.IntegrityError:
            return "Username already exists"
        finally:
            conn.close()

        return redirect("/login")

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = sqlite3.connect("users.db")
        cur = conn.cursor()

        cur.execute(
            "SELECT id, username, password FROM users WHERE username = ?",
            (username,),
        )
        user = cur.fetchone()
        conn.close()

        if not user:
            return "Invalid Username or Password"

        stored_password = user[2]  # bytes (BLOB)

        if bcrypt.checkpw(password.encode("utf-8"), stored_password):
            session["user"] = username
            return redirect("/")

        return "Invalid Username or Password"

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect("/login")


if __name__ == "__main__":
    app.run(debug=True)
