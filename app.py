from flask import Flask, render_template, request, redirect, url_for, flash, session, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from utils.crypto_utils import encrypt_file, decrypt_file, generate_sha256
import sqlite3, os, datetime

app = Flask(__name__)
app.secret_key = "super_secret_key"

DB_PATH = "database/users.db"
UPLOAD_FOLDER = "static/uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)


# ===========================================================
# Database Helper
# ===========================================================
def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


# ===========================================================
# Home
# ===========================================================
@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


# ===========================================================
# Register
# ===========================================================
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        mobile = request.form['mobile']
        password = request.form['password']

        hashed_password = generate_password_hash(password)

        conn = get_db_connection()
        if conn.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
            flash("Email already registered!", "danger")
            conn.close()
            return redirect(url_for('register'))

        conn.execute("""
            INSERT INTO users (username, email, mobile, password_hash, role)
            VALUES (?, ?, ?, ?, 'user')
        """, (username, email, mobile, hashed_password))
        conn.commit()
        conn.close()

        flash("Registration successful! Please log in.", "success")
        return redirect(url_for('login'))

    return render_template('register.html')


# ===========================================================
# Login
# ===========================================================
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']

        conn = get_db_connection()
        user = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        conn.close()

        if user and check_password_hash(user['password_hash'], password):
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['role'] = user['role']
            flash("Login successful!", "success")

            return redirect(url_for('admin_panel' if user['role'] == 'admin' else 'dashboard'))
        else:
            flash("Invalid email or password!", "danger")

    return render_template('login.html')


# ===========================================================
# Logout  ✅ FIXED
# ===========================================================
@app.route('/logout', methods=['GET', 'POST'])
def logout():
    session.clear()
    flash("Logged out successfully!", "info")
    return redirect(url_for('login'))


# ===========================================================
# User Dashboard
# ===========================================================
@app.route('/dashboard', methods=['GET', 'POST'])
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    if request.method == 'POST':
        file = request.files.get('file')
        if file:
            temp_path = os.path.join("static", "temp_" + file.filename)
            final_path = os.path.join(UPLOAD_FOLDER, file.filename)

            file.save(temp_path)
            encrypt_file(temp_path, final_path)
            os.remove(temp_path)

            file_hash = generate_sha256(final_path)

            conn = get_db_connection()
            conn.execute("""
                INSERT INTO files (filename, uploader, filehash, uploaded_at)
                VALUES (?, ?, ?, ?)
            """, (file.filename, session['username'], file_hash, datetime.datetime.now()))
            conn.commit()
            conn.close()

            flash("File uploaded and encrypted successfully!", "success")

    conn = get_db_connection()
    files = conn.execute(
        "SELECT filename FROM files WHERE uploader=?",
        (session['username'],)
    ).fetchall()
    conn.close()

    return render_template('dashboard.html', files=files)


# ===========================================================
# Download (GET only – correct)
# ===========================================================
@app.route('/download/<filename>')
def download(filename):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    filepath = os.path.join(UPLOAD_FOLDER, filename)

    conn = get_db_connection()
    record = conn.execute(
        "SELECT filehash FROM files WHERE filename=?",
        (filename,)
    ).fetchone()
    conn.close()

    if not record:
        flash("File not found!", "danger")
        return redirect(url_for('dashboard'))

    if generate_sha256(filepath) != record['filehash']:
        flash("Integrity check failed!", "danger")
        return redirect(url_for('dashboard'))

    decrypted_path = os.path.join("static", "decrypted_" + filename)
    decrypt_file(filepath, decrypted_path)

    return send_file(decrypted_path, as_attachment=True, download_name=filename)


# ===========================================================
# Admin Dashboard
# ===========================================================
@app.route('/admin')
def admin_panel():
    if session.get('role') != 'admin':
        flash("Admins only!", "danger")
        return redirect(url_for('login'))

    conn = get_db_connection()
    users = conn.execute("SELECT id, username, email, role FROM users").fetchall()
    files = conn.execute("SELECT filename, uploader FROM files").fetchall()
    conn.close()

    return render_template('admin_dashboard.html', users=users, files=files)


# ===========================================================
# Delete User (POST only)
# ===========================================================
@app.route('/delete_user/<int:user_id>', methods=['POST'])
def delete_user(user_id):
    if session.get('role') != 'admin':
        flash("Admins only!", "danger")
        return redirect(url_for('login'))

    conn = get_db_connection()
    conn.execute("DELETE FROM users WHERE id=? AND role!='admin'", (user_id,))
    conn.commit()
    conn.close()

    flash("User deleted successfully!", "info")
    return redirect(url_for('admin_panel'))


# ===========================================================
# Main
# ===========================================================
if __name__ == '__main__':
    app.run(debug=True)
