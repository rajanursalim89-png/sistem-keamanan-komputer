import os
import base64
from flask import Flask, render_template, request, redirect, url_for, send_file
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from werkzeug.utils import secure_filename
from io import BytesIO

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = 'uploads'

# --- 1. PERSISTENCE KEY ---
KEY_FILE = "secret.key"
if not os.path.exists(KEY_FILE):
    key = Fernet.generate_key()
    with open(KEY_FILE, "wb") as f:
        f.write(key)

with open(KEY_FILE, "rb") as f:
    KEY = f.read()

cipher_suite = Fernet(KEY)

if not os.path.exists(app.config['UPLOAD_FOLDER']):
    os.makedirs(app.config['UPLOAD_FOLDER'])

# --- LOGIKA ENKRIPSI & DEKRIPSI ---
def encrypt_high_security(data):
    salt = os.urandom(16)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=500000)
    key = base64.urlsafe_b64encode(kdf.derive(KEY))
    fernet = Fernet(key)
    return salt + fernet.encrypt(data)

def decrypt_data(encrypted_data):
    try:
        return cipher_suite.decrypt(encrypted_data)
    except Exception:
        salt = encrypted_data[:16]
        actual_encrypted_data = encrypted_data[16:]
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=500000)
        key = base64.urlsafe_b64encode(kdf.derive(KEY))
        return Fernet(key).decrypt(actual_encrypted_data)

# --- RUTE APLIKASI ---
@app.route('/')
def index():
    return redirect(url_for('pilih_keamanan'))

@app.route('/pilih-keamanan')
def pilih_keamanan():
    return render_template('keamanan.html')

@app.route('/dashboard', methods=['GET', 'POST'])
def dashboard():
    level = request.args.get('level', 'biasa')
    if request.method == 'POST':
        file = request.files.get('file')
        if file and file.filename:
            filename = secure_filename(file.filename)
            data = file.read()
            if level == 'tinggi':
                encrypted_data = encrypt_high_security(data)
            else:
                encrypted_data = cipher_suite.encrypt(data)
            with open(os.path.join(app.config['UPLOAD_FOLDER'], filename), 'wb') as f:
                f.write(encrypted_data)
            return redirect(url_for('dashboard', level=level))

    # Ambil detail file untuk ditampilkan di tabel
    files_info = []
    for f in os.listdir(app.config['UPLOAD_FOLDER']):
        path = os.path.join(app.config['UPLOAD_FOLDER'], f)
        size = os.path.getsize(path)
        files_info.append({
            'name': f,
            'size': size,
            'mode': 'Tinggi' if size > 100 else 'Biasa'
        })
    return render_template('dashboard.html', files=files_info, level=level)

@app.route('/download/<filename>')
def download(filename):
    path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
    with open(path, 'rb') as f:
        encrypted_data = f.read()
    decrypted_data = decrypt_data(encrypted_data)
    return send_file(BytesIO(decrypted_data), download_name=filename, as_attachment=True)

@app.route('/delete/<filename>')
def delete(filename):
    level = request.args.get('level', 'biasa')
    path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
    if os.path.exists(path):
        os.remove(path)
    return redirect(url_for('dashboard', level=level))

if __name__ == '__main__':
    app.run(debug=True)
