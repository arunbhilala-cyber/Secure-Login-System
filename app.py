from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash
)
from flask_bcrypt import Bcrypt
import sqlite3
import re
import pyotp
import qrcode
import base64
from io import BytesIO

app = Flask(__name__)

# Internship/demo secret key.
# For production, load this from an environment variable.
app.secret_key = "secure-login-internship-secret-key"

bcrypt = Bcrypt(app)

DATABASE = "users.db"


def get_db_connection():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db_connection()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            totp_secret TEXT
        )
    """)

    conn.commit()
    conn.close()


def valid_email(email):
    pattern = r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"
    return re.match(pattern, email)


def generate_qr_code(uri):
    qr = qrcode.QRCode(
        version=1,
        box_size=8,
        border=3
    )

    qr.add_data(uri)
    qr.make(fit=True)

    image = qr.make_image()

    buffer = BytesIO()
    image.save(buffer, format="PNG")

    encoded = base64.b64encode(
        buffer.getvalue()
    ).decode("utf-8")

    return encoded


@app.route("/")
def home():
    if session.get("authenticated"):
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":

        username = request.form.get(
            "username",
            ""
        ).strip()

        email = request.form.get(
            "email",
            ""
        ).strip().lower()

        password = request.form.get(
            "password",
            ""
        )

        if not username or not email or not password:
            flash(
                "All fields are required.",
                "error"
            )
            return render_template(
                "register.html"
            )

        if len(username) < 3:
            flash(
                "Username must contain at least 3 characters.",
                "error"
            )
            return render_template(
                "register.html"
            )

        if not valid_email(email):
            flash(
                "Please enter a valid email address.",
                "error"
            )
            return render_template(
                "register.html"
            )

        if len(password) < 8:
            flash(
                "Password must contain at least 8 characters.",
                "error"
            )
            return render_template(
                "register.html"
            )

        hashed_password = bcrypt.generate_password_hash(
            password
        ).decode("utf-8")

        # Generate unique TOTP secret for user
        totp_secret = pyotp.random_base32()

        conn = get_db_connection()

        try:
            cursor = conn.execute(
                """
                INSERT INTO users
                (username, email, password, totp_secret)
                VALUES (?, ?, ?, ?)
                """,
                (
                    username,
                    email,
                    hashed_password,
                    totp_secret
                )
            )

            conn.commit()

            user_id = cursor.lastrowid

        except sqlite3.IntegrityError:
            conn.close()

            flash(
                "Username or email already exists.",
                "error"
            )

            return render_template(
                "register.html"
            )

        conn.close()

        session.clear()

        session["setup_user_id"] = user_id

        flash(
            "Account created. Set up Two-Factor Authentication.",
            "success"
        )

        return redirect(
            url_for("setup_2fa")
        )

    return render_template(
        "register.html"
    )


@app.route("/setup-2fa")
def setup_2fa():

    user_id = session.get(
        "setup_user_id"
    )

    if not user_id:
        return redirect(
            url_for("login")
        )

    conn = get_db_connection()

    user = conn.execute(
        """
        SELECT * FROM users
        WHERE id = ?
        """,
        (user_id,)
    ).fetchone()

    conn.close()

    if not user:
        return redirect(
            url_for("register")
        )

    totp = pyotp.TOTP(
        user["totp_secret"]
    )

    provisioning_uri = totp.provisioning_uri(
        name=user["email"],
        issuer_name="Secure Login System"
    )

    qr_code = generate_qr_code(
        provisioning_uri
    )

    return render_template(
        "setup_2fa.html",
        qr_code=qr_code,
        secret=user["totp_secret"]
    )


@app.route(
    "/verify-2fa-setup",
    methods=["POST"]
)
def verify_2fa_setup():

    user_id = session.get(
        "setup_user_id"
    )

    if not user_id:
        return redirect(
            url_for("login")
        )

    otp = request.form.get(
        "otp",
        ""
    ).strip()

    conn = get_db_connection()

    user = conn.execute(
        """
        SELECT * FROM users
        WHERE id = ?
        """,
        (user_id,)
    ).fetchone()

    conn.close()

    if not user:
        return redirect(
            url_for("register")
        )

    totp = pyotp.TOTP(
        user["totp_secret"]
    )

    if totp.verify(
        otp,
        valid_window=1
    ):

        session.pop(
            "setup_user_id",
            None
        )

        flash(
            "2FA setup successful. Please login.",
            "success"
        )

        return redirect(
            url_for("login")
        )

    flash(
        "Invalid OTP. Please try again.",
        "error"
    )

    return redirect(
        url_for("setup_2fa")
    )


@app.route(
    "/login",
    methods=["GET", "POST"]
)
def login():

    if request.method == "POST":

        email = request.form.get(
            "email",
            ""
        ).strip().lower()

        password = request.form.get(
            "password",
            ""
        )

        if not email or not password:

            flash(
                "Email and password are required.",
                "error"
            )

            return render_template(
                "login.html"
            )

        conn = get_db_connection()

        user = conn.execute(
            """
            SELECT * FROM users
            WHERE email = ?
            """,
            (email,)
        ).fetchone()

        conn.close()

        if user and bcrypt.check_password_hash(
            user["password"],
            password
        ):

            session.clear()

            session["pending_user_id"] = user["id"]

            return redirect(
                url_for("verify_2fa")
            )

        flash(
            "Invalid email or password.",
            "error"
        )

    return render_template(
        "login.html"
    )


@app.route(
    "/verify-2fa",
    methods=["GET", "POST"]
)
def verify_2fa():

    user_id = session.get(
        "pending_user_id"
    )

    if not user_id:

        return redirect(
            url_for("login")
        )

    conn = get_db_connection()

    user = conn.execute(
        """
        SELECT * FROM users
        WHERE id = ?
        """,
        (user_id,)
    ).fetchone()

    conn.close()

    if not user:

        session.clear()

        return redirect(
            url_for("login")
        )

    if request.method == "POST":

        otp = request.form.get(
            "otp",
            ""
        ).strip()

        totp = pyotp.TOTP(
            user["totp_secret"]
        )

        if totp.verify(
            otp,
            valid_window=1
        ):

            session.clear()

            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["authenticated"] = True

            flash(
                "Login successful. 2FA verified.",
                "success"
            )

            return redirect(
                url_for("dashboard")
            )

        flash(
            "Invalid or expired OTP.",
            "error"
        )

    return render_template(
        "verify_2fa.html"
    )


@app.route("/dashboard")
def dashboard():

    if not session.get(
        "authenticated"
    ):

        flash(
            "Please login to continue.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    return render_template(
        "dashboard.html",
        username=session.get(
            "username"
        )
    )


@app.route("/logout")
def logout():

    session.clear()

    flash(
        "You have been logged out successfully.",
        "success"
    )

    return redirect(
        url_for("login")
    )


if __name__ == "__main__":

    init_db()

    app.run(
        debug=True,
        host="127.0.0.1",
        port=5000
    )