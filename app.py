from flask import Flask, request, redirect, session, render_template_string
from flask_bcrypt import Bcrypt
import sqlite3
import re

app = Flask(__name__)
app.secret_key = "supersecretkey"

bcrypt = Bcrypt(app)

# -------------------------------
# DATABASE SETUP
# -------------------------------

conn = sqlite3.connect("users.db")
cursor = conn.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password TEXT
)
""")

conn.commit()
conn.close()

# -------------------------------
# HTML TEMPLATES
# -------------------------------

register_page = """
<!DOCTYPE html>
<html>
<head>
    <title>Register</title>
</head>
<body>

<h2>User Registration</h2>

<form method="POST">

    <input type="text" name="username" placeholder="Username" required><br><br>

    <input type="password" name="password" placeholder="Password" required><br><br>

    <button type="submit">Register</button>

</form>

<p>{{ message }}</p>

<a href="/login">Already have an account? Login</a>

</body>
</html>
"""

login_page = """
<!DOCTYPE html>
<html>
<head>
    <title>Login</title>
</head>
<body>

<h2>User Login</h2>

<form method="POST">

    <input type="text" name="username" placeholder="Username" required><br><br>

    <input type="password" name="password" placeholder="Password" required><br><br>

    <button type="submit">Login</button>

</form>

<p>{{ message }}</p>

<a href="/register">Create New Account</a>

</body>
</html>
"""

dashboard_page = """
<!DOCTYPE html>
<html>
<head>
    <title>Dashboard</title>
</head>
<body>

<h2>Welcome {{ user }}</h2>

<p>Secure Login Successful</p>

<a href="/logout">Logout</a>

</body>
</html>
"""

# -------------------------------
# HOME
# -------------------------------

@app.route('/')
def home():
    return redirect('/login')

# -------------------------------
# REGISTER
# -------------------------------

@app.route('/register', methods=['GET', 'POST'])
def register():

    message = ""

    if request.method == 'POST':

        username = request.form['username']
        password = request.form['password']

        # Input Validation
        if not re.match(r'^[A-Za-z0-9_]{4,20}$', username):
            message = "Invalid Username"

        elif len(password) < 6:
            message = "Password must be at least 6 characters"

        else:

            # Hash Password
            hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')

            try:
                conn = sqlite3.connect("users.db")
                cursor = conn.cursor()

                # SQL Injection Protection
                cursor.execute(
                    "INSERT INTO users (username, password) VALUES (?, ?)",
                    (username, hashed_password)
                )

                conn.commit()
                conn.close()

                return redirect('/login')

            except:
                message = "Username already exists"

    return render_template_string(register_page, message=message)

# -------------------------------
# LOGIN
# -------------------------------

@app.route('/login', methods=['GET', 'POST'])
def login():

    message = ""

    if request.method == 'POST':

        username = request.form['username']
        password = request.form['password']

        conn = sqlite3.connect("users.db")
        cursor = conn.cursor()

        cursor.execute(
            "SELECT * FROM users WHERE username=?",
            (username,)
        )

        user = cursor.fetchone()

        conn.close()

        if user and bcrypt.check_password_hash(user[2], password):

            session['user'] = username

            return redirect('/dashboard')

        else:
            message = "Invalid Username or Password"

    return render_template_string(login_page, message=message)

# -------------------------------
# DASHBOARD
# -------------------------------

@app.route('/dashboard')
def dashboard():

    if 'user' in session:
        return render_template_string(
            dashboard_page,
            user=session['user']
        )

    return redirect('/login')

# -------------------------------
# LOGOUT
# -------------------------------

@app.route('/logout')
def logout():

    session.pop('user', None)

    return redirect('/login')

# -------------------------------
# RUN APPLICATION
# -------------------------------

if __name__ == '__main__':
    app.run(debug=True)