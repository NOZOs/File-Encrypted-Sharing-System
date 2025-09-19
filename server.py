# server.py - Server-side implementation with OTP
import socket
import threading
import sqlite3
import os
import json
import hashlib
import uuid
import hmac
import time
import base64
import random
import smtplib
from email.message import EmailMessage
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

# Server configuration
HOST = '127.0.0.1'
PORT = 8888
STORAGE_PATH = 'server_storage/'
DB_PATH = 'server_database.db'
EMAIL_FROM = 'comp3334xiesir@gmail.com'
EMAIL_PASSWORD = 'dkyo aprh folq mavk'

if not os.path.exists(STORAGE_PATH):
    os.makedirs(STORAGE_PATH)

otp_storage = {}

def setup_database():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute('''CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        salt TEXT NOT NULL,
        email TEXT NOT NULL,
        public_key TEXT NOT NULL
    )''')
    cur.execute('''CREATE TABLE IF NOT EXISTS files (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        filename TEXT NOT NULL,
        owner_id INTEGER NOT NULL,
        encrypted_key TEXT NOT NULL,
        iv TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        FOREIGN KEY (owner_id) REFERENCES users (id)
    )''')
    cur.execute('''CREATE TABLE IF NOT EXISTS file_sharing (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        file_id INTEGER NOT NULL,
        shared_with_id INTEGER NOT NULL,
        shared_key TEXT NOT NULL,
        timestamp TEXT NOT NULL,
    FOREIGN KEY (file_id) REFERENCES files (id),
        FOREIGN KEY (shared_with_id) REFERENCES users (id)
    )''')
    cur.execute('''CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        action TEXT NOT NULL,
        details TEXT,
        timestamp TEXT NOT NULL,
        signature TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users (id)
    )''')
    cur.execute("SELECT id FROM users WHERE username = 'admin'")
    admin = cur.fetchone()
    if not admin:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
        public_key = private_key.public_key()
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        salt = uuid.uuid4().hex
        password_hash = hashlib.sha256(('admin_password' + salt).encode()).hexdigest()
        cur.execute("INSERT INTO users (username, password_hash, salt, email, public_key) VALUES (?, ?, ?, ?, ?)", 
                    ('admin', password_hash, salt, 'admin@example.com', public_pem.decode('utf-8')))
    conn.commit()
    conn.close()

def hash_password(password, salt):
    return hashlib.sha256((password + salt).encode()).hexdigest()

def validate_filename(filename):
    if '..' in filename or '/' in filename or '\\' in filename:
        return False
    return True

def generate_signature(user_id, action, details, timestamp, conn):
    cur = conn.cursor()
    cur.execute("SELECT salt FROM users WHERE id = ?", (user_id,))
    result = cur.fetchone()
    if not result:
        return None
    salt = result[0]
    message = f"{user_id}:{action}:{details}:{timestamp}"
    return hmac.new(salt.encode(), message.encode(), hashlib.sha256).hexdigest()

def log_action(user_id, action, details, conn):
    timestamp = time.strftime('%Y-%m-%d %H:%M:%S')
    signature = generate_signature(user_id, action, details, timestamp, conn)
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO audit_logs (user_id, action, details, timestamp, signature) VALUES (?, ?, ?, ?, ?)",
        (user_id, action, details, timestamp, signature)
    )
    conn.commit()

def generate_otp():
    return ''.join(str(random.randint(0, 6)) for _ in range(6))

def send_otp_email(to_email, otp):
    try:
        server = smtplib.SMTP('smtp.gmail.com', 587)
        server.starttls()
        server.login(EMAIL_FROM, EMAIL_PASSWORD)
        msg = EmailMessage()
        msg['Subject'] = 'OTP Verification'
        msg['From'] = EMAIL_FROM
        msg['To'] = to_email
        msg.set_content(f"Your OTP is: {otp}")
        server.send_message(msg)
        server.quit()
        return True
    except Exception as e:
        print(f"[SERVER] Email sending error: {e}")
        return False

def handle_register(data, conn):
    username = data.get('username')
    password = data.get('password')
    email = data.get('email')
    public_key = data.get('public_key')
    if not (username and password and email and public_key):
        return {'status': 'error', 'message': 'Missing required fields'}
    if "'" in username or '"' in username:
        return {'status': 'error', 'message': 'Invalid characters in username'}
    try:
        cur = conn.cursor()
        cur.execute("SELECT id FROM users WHERE username = ?", (username,))
        if cur.fetchone():
            return {'status': 'error', 'message': 'Username already exists'}
        otp = generate_otp()
        if send_otp_email(email, otp):
            otp_storage[f"{username}_register"] = {'otp': otp, 'data': data}
            return {'status': 'success', 'message': 'OTP sent to your email'}
        else:
            return {'status': 'error', 'message': 'Failed to send OTP'}
    except sqlite3.Error as e:
        return {'status': 'error', 'message': f'Database error: {e}'}

def handle_login(data, conn):
    username = data.get('username')
    password = data.get('password')
    if not (username and password):
        return {'status': 'error', 'message': 'Missing required fields'}
    try:
        cur = conn.cursor()
        cur.execute("SELECT id, password_hash, salt, email FROM users WHERE username = ?", (username,))
        user = cur.fetchone()
        if not user:
            return {'status': 'error', 'message': 'Invalid username or password'}
        user_id, stored_hash, salt, email = user
        if hash_password(password, salt) != stored_hash:
            log_action(user_id, 'LOGIN_FAILED', f"Failed login attempt for user {username}", conn)
            return {'status': 'error', 'message': 'Invalid username or password'}
        otp = generate_otp()
        if send_otp_email(email, otp):
            otp_storage[f"{username}_login"] = {'otp': otp, 'user_id': user_id}
            return {'status': 'success', 'message': 'OTP sent to your email'}
        else:
            return {'status': 'error', 'message': 'Failed to send OTP'}
    except sqlite3.Error as e:
        return {'status': 'error', 'message': f'Database error: {e}'}

def handle_reset_password(data, conn):
    username = data.get('username')
    email = data.get('email')
    new_password = data.get('new_password')
    if not (username and email and new_password):
        return {'status': 'error', 'message': 'Missing required fields'}
    try:
        cur = conn.cursor()
        cur.execute("SELECT id, email FROM users WHERE username = ?", (username,))
        user = cur.fetchone()
        if not user or user[1] != email:
            return {'status': 'error', 'message': 'Invalid username or email'}
        user_id = user[0]
        otp = generate_otp()
        if send_otp_email(email, otp):
            otp_storage[f"{username}_reset_password"] = {
                'otp': otp,
                'data': {'username': username, 'new_password': new_password, 'user_id': user_id}
            }
            return {'status': 'success', 'message': 'OTP sent to your email'}
        else:
            return {'status': 'error', 'message': 'Failed to send OTP'}
    except sqlite3.Error as e:
        return {'status': 'error', 'message': f'Database error: {e}'}

def verify_otp(data, conn):
    username = data.get('username')
    input_otp = data.get('otp')
    otp_type = data.get('type')
    key = f"{username}_{otp_type}"
    stored = otp_storage.get(key)
    if not stored or stored['otp'] != input_otp:
        return {'status': 'error', 'message': 'Invalid OTP'}
    if otp_type == 'register':
        reg_data = stored['data']
        try:
            cur = conn.cursor()
            salt = uuid.uuid4().hex
            password_hash = hash_password(reg_data['password'], salt)
            cur.execute(
                "INSERT INTO users (username, password_hash, salt, email, public_key) VALUES (?, ?, ?, ?, ?)",
                (reg_data['username'], password_hash, salt, reg_data['email'], reg_data['public_key'])
            )
            conn.commit()
            user_id = cur.lastrowid
            log_action(user_id, 'REGISTER', f"User {reg_data['username']} registered", conn)
            del otp_storage[key]
            return {'status': 'success', 'message': 'Registration successful'}
        except sqlite3.Error as e:
            return {'status': 'error', 'message': f'Database error: {e}'}
    elif otp_type == 'login':
        user_id = stored['user_id']
        cur = conn.cursor()
        cur.execute("SELECT username FROM users WHERE id = ?", (user_id,))
        username = cur.fetchone()[0]
        log_action(user_id, 'LOGIN_SUCCESS', f"User {username} logged in", conn)
        del otp_storage[key]
        return {
            'status': 'success',
            'message': 'Login successful',
            'user_id': user_id,
            'username': username
        }
    elif otp_type == 'reset_password':
        reset_data = stored['data']
        try:
            cur = conn.cursor()
            salt = uuid.uuid4().hex
            password_hash = hash_password(reset_data['new_password'], salt)
            cur.execute(
                "UPDATE users SET password_hash = ?, salt = ? WHERE id = ?",
                (password_hash, salt, reset_data['user_id'])
            )
            conn.commit()
            log_action(reset_data['user_id'], 'PASSWORD_RESET', f"Password reset for user {username}", conn)
            del otp_storage[key]
            return {'status': 'success', 'message': 'Password reset successful'}
        except sqlite3.Error as e:
            return {'status': 'error', 'message': f'Database error: {e}'}

def handle_get_public_key(data, conn):
    username = data.get('username')
    if not username:
        return {'status': 'error', 'message': 'Missing username'}
    try:
        cur = conn.cursor()
        cur.execute("SELECT public_key FROM users WHERE username = ?", (username,))
        result = cur.fetchone()
        if not result:
            return {'status': 'error', 'message': 'User not found'}
        return {'status': 'success', 'public_key': result[0]}
    except sqlite3.Error as e:
        return {'status': 'error', 'message': f'Database error: {e}'}

def handle_upload_file(data, conn):
    user_id = data.get('user_id')
    filename = data.get('filename')
    encrypted_data = data.get('encrypted_data')
    encrypted_key = data.get('encrypted_key')
    iv = data.get('iv')
    if not (user_id and filename and encrypted_data and encrypted_key and iv):
        return {'status': 'error', 'message': 'Missing required fields'}
    if not validate_filename(filename):
        return {'status': 'error', 'message': 'Invalid filename'}
    try:
        cur = conn.cursor()
        cur.execute("SELECT username FROM users WHERE id = ?", (user_id,))
        username = cur.fetchone()[0]
        timestamp = time.strftime('%Y-%m-%d %H:%M:%S')
        cur.execute(
            "INSERT INTO files (filename, owner_id, encrypted_key, iv, timestamp) VALUES (?, ?, ?, ?, ?)",
            (filename, user_id, encrypted_key, iv, timestamp)
        )
        conn.commit()
        file_id = cur.lastrowid
        safe_filename = f"{file_id}_{user_id}_{uuid.uuid4().hex}"
        file_path = os.path.join(STORAGE_PATH, safe_filename)
        with open(file_path, 'wb') as f:
            f.write(base64.b64decode(encrypted_data))
        log_action(user_id, 'UPLOAD', f"User {username} uploaded file: {filename}", conn)
        return {'status': 'success', 'message': 'File uploaded successfully', 'file_id': file_id}
    except base64.binascii.Error as e:
        return {'status': 'error', 'message': f'Base64 decoding error: {e}'}
    except sqlite3.Error as e:
        return {'status': 'error', 'message': f'Database error: {e}'}
    except Exception as e:
        return {'status': 'error', 'message': f'Error: {e}'}

def handle_download_file(data, conn):
    user_id = data.get('user_id')
    file_id = data.get('file_id')
    if not (user_id and file_id):
        return {'status': 'error', 'message': 'Missing required fields'}
    try:
        cur = conn.cursor()
        cur.execute("SELECT username FROM users WHERE id = ?", (user_id,))
        username = cur.fetchone()[0]
        cur.execute("""SELECT f.filename, f.encrypted_key, f.iv, f.owner_id 
                       FROM files f 
                       WHERE f.id = ? AND (f.owner_id = ? OR EXISTS (
                           SELECT 1 FROM file_sharing fs 
                           WHERE fs.file_id = f.id AND fs.shared_with_id = ?))""",
                    (file_id, user_id, user_id))
        file_info = cur.fetchone()
        if not file_info:
            return {'status': 'error', 'message': 'File not found or access denied'}
        filename, encrypted_key, iv, owner_id = file_info
        shared_key = None
        if owner_id != user_id:
            cur.execute("SELECT shared_key FROM file_sharing WHERE file_id = ? AND shared_with_id = ?",
                        (file_id, user_id))
            shared_key = cur.fetchone()[0]
        safe_filename = None
        for filename_entry in os.listdir(STORAGE_PATH):
            if filename_entry.startswith(f"{file_id}_{owner_id}_"):
                safe_filename = filename_entry
                break
        if not safe_filename:
            return {'status': 'error', 'message': 'File data not found'}
        file_path = os.path.join(STORAGE_PATH, safe_filename)
        with open(file_path, 'rb') as f:
            encrypted_data = base64.b64encode(f.read()).decode()
        log_action(user_id, 'DOWNLOAD', f"User {username} downloaded file: {filename}", conn)
        result = {'status': 'success', 'filename': filename, 'encrypted_data': encrypted_data, 'iv': iv}
        if owner_id == user_id:
            result['encrypted_key'] = encrypted_key
        else:
            result['shared_key'] = shared_key
        return result
    except sqlite3.Error as e:
        return {'status': 'error', 'message': f'Database error: {e}'}
    except Exception as e:
        return {'status': 'error', 'message': f'Error: {e}'}

def handle_list_files(data, conn):
    user_id = data.get('user_id')
    if not user_id:
        return {'status': 'error', 'message': 'Missing user_id'}
    try:
        cur = conn.cursor()
        cur.execute("SELECT id, filename, timestamp FROM files WHERE owner_id = ? ORDER BY timestamp DESC",
                    (user_id,))
        owned_files = [{'id': row[0], 'filename': row[1], 'timestamp': row[2], 'type': 'owned'} for row in cur.fetchall()]
        cur.execute("""SELECT f.id, f.filename, fs.timestamp, u.username
                       FROM files f
                       JOIN file_sharing fs ON f.id = fs.file_id
                       JOIN users u ON f.owner_id = u.id
                       WHERE fs.shared_with_id = ? ORDER BY fs.timestamp DESC""",
                    (user_id,))
        shared_files = [{'id': row[0], 'filename': row[1], 'timestamp': row[2], 'shared_by': row[3], 'type': 'shared'} 
                        for row in cur.fetchall()]
        return {'status': 'success', 'owned_files': owned_files, 'shared_files': shared_files}
    except sqlite3.Error as e:
        return {'status': 'error', 'message': f'Database error: {e}'}

def handle_share_file(data, conn):
    user_id = data.get('user_id')
    file_id = data.get('file_id')
    share_with_username = data.get('share_with')
    shared_key = data.get('shared_key')
    if not (user_id and file_id and share_with_username and shared_key):
        return {'status': 'error', 'message': 'Missing required fields'}
    try:
        cur = conn.cursor()
        cur.execute("SELECT username FROM users WHERE id = ?", (user_id,))
        username = cur.fetchone()[0]
        cur.execute("SELECT filename FROM files WHERE id = ? AND owner_id = ?", (file_id, user_id))
        file_result = cur.fetchone()
        if not file_result:
            return {'status': 'error', 'message': 'File not found or you are not the owner'}
        filename = file_result[0]
        cur.execute("SELECT id FROM users WHERE username = ?", (share_with_username,))
        share_user = cur.fetchone()
        if not share_user:
            return {'status': 'error', 'message': 'User to share with not found'}
        share_user_id = share_user[0]
        cur.execute("SELECT id FROM file_sharing WHERE file_id = ? AND shared_with_id = ?", 
                    (file_id, share_user_id))
        if cur.fetchone():
            return {'status': 'error', 'message': 'File already shared with this user'}
        timestamp = time.strftime('%Y-%m-%d %H:%M:%S')
        cur.execute(
            "INSERT INTO file_sharing (file_id, shared_with_id, shared_key, timestamp) VALUES (?, ?, ?, ?)",
            (file_id, share_user_id, shared_key, timestamp)
        )
        conn.commit()
        log_action(user_id, 'SHARE', f"User {username} shared file {filename} with {share_with_username}", conn)
        return {'status': 'success', 'message': f'File shared with {share_with_username}'}
    except sqlite3.Error as e:
        return {'status': 'error', 'message': f'Database error: {e}'}

def handle_delete_file(data, conn):
    user_id = data.get('user_id')
    file_id = data.get('file_id')
    if not (user_id and file_id):
        return {'status': 'error', 'message': 'Missing required fields'}
    try:
        cur = conn.cursor()
        cur.execute("SELECT username FROM users WHERE id = ?", (user_id,))
        username = cur.fetchone()[0]
        cur.execute("SELECT filename, owner_id FROM files WHERE id = ?", (file_id,))
        file_result = cur.fetchone()
        if not file_result:
            return {'status': 'error', 'message': 'File not found'}
        filename, owner_id = file_result
        if owner_id != user_id:
            return {'status': 'error', 'message': 'You are not the owner of this file'}
        safe_filename = None
        for filename_entry in os.listdir(STORAGE_PATH):
            if filename_entry.startswith(f"{file_id}_{owner_id}_"):
                safe_filename = filename_entry
                break
        if safe_filename:
            os.remove(os.path.join(STORAGE_PATH, safe_filename))
        cur.execute("DELETE FROM file_sharing WHERE file_id = ?", (file_id,))
        cur.execute("DELETE FROM files WHERE id = ?", (file_id,))
        conn.commit()
        log_action(user_id, 'DELETE', f"User {username} deleted file: {filename}", conn)
        return {'status': 'success', 'message': 'File deleted successfully'}
    except sqlite3.Error as e:
        return {'status': 'error', 'message': f'Database error: {e}'}
    except Exception as e:
        return {'status': 'error', 'message': f'Error: {e}'}

def handle_view_logs(data, conn):
    user_id = data.get('user_id')
    if not user_id:
        return {'status': 'error', 'message': 'Missing user_id'}
    try:
        cur = conn.cursor()
        cur.execute("SELECT username FROM users WHERE id = ? AND username = 'admin'", (user_id,))
        if not cur.fetchone():
            return {'status': 'error', 'message': 'Only admin can view logs'}
        cur.execute("""SELECT l.id, u.username, l.action, l.details, l.timestamp, l.signature
                       FROM audit_logs l
                       LEFT JOIN users u ON l.user_id = u.id
                       ORDER BY l.timestamp DESC
                       LIMIT 100""")
        logs = [{'id': row[0], 'username': row[1] if row[1] else 'System', 'action': row[2], 
                 'details': row[3], 'timestamp': row[4], 'signature': row[5]} for row in cur.fetchall()]
        return {'status': 'success', 'logs': logs}
    except sqlite3.Error as e:
        return {'status': 'error', 'message': f'Database error: {e}'}

def handle_logout(data, conn):
    user_id = data.get('user_id')
    if not user_id:
        return {'status': 'error', 'message': 'Missing user_id'}
    try:
        cur = conn.cursor()
        cur.execute("SELECT username FROM users WHERE id = ?", (user_id,))
        username_result = cur.fetchone()
        if username_result:
            username = username_result[0]
            log_action(user_id, 'LOGOUT', f"User {username} logged out", conn)
        return {'status': 'success', 'message': 'Logged out successfully'}
    except sqlite3.Error as e:
        return {'status': 'error', 'message': f'Database error: {e}'}

def handle_client(client_socket, addr):
    print(f"[SERVER] New connection from {addr}")
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        while True:
            data = b""
            while True:
                chunk = client_socket.recv(4096)
                if not chunk:
                    break
                data += chunk
                try:
                    json.loads(data.decode('utf-8'))
                    break
                except json.JSONDecodeError:
                    continue
            if not data:
                break
            try:
                request = json.loads(data.decode('utf-8'))
                command = request.get('command')
                data = request.get('data', {})
                response = {'status': 'error', 'message': 'Unknown command'}
                if command == 'register':
                    response = handle_register(data, conn)
                elif command == 'login':
                    response = handle_login(data, conn)
                elif command == 'verify_otp':
                    response = verify_otp(data, conn)
                elif command == 'reset_password':
                    response = handle_reset_password(data, conn)
                elif command == 'get_public_key':
                    response = handle_get_public_key(data, conn)
                elif command == 'upload_file':
                    response = handle_upload_file(data, conn)
                elif command == 'download_file':
                    response = handle_download_file(data, conn)
                elif command == 'list_files':
                    response = handle_list_files(data, conn)
                elif command == 'share_file':
                    response = handle_share_file(data, conn)
                elif command == 'delete_file':
                    response = handle_delete_file(data, conn)
                elif command == 'view_logs':
                    response = handle_view_logs(data, conn)
                elif command == 'logout':
                    response = handle_logout(data, conn)
                response_json = json.dumps(response).encode('utf-8')
                client_socket.sendall(response_json)
            except json.JSONDecodeError as e:
                print(f"[SERVER] JSON decode error from {addr}: {e} - Received: {data}")
                response = {'status': 'error', 'message': f'Invalid JSON: {e}'}
                client_socket.sendall(json.dumps(response).encode('utf-8'))
    except Exception as e:
        print(f"[SERVER] Error handling client {addr}: {e}")
    finally:
        conn.close()
        client_socket.close()
        print(f"[SERVER] Connection closed for {addr}")

def start_server():
    setup_database()
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server_socket.bind((HOST, PORT))
        server_socket.listen(5)
        print(f"[SERVER] Server started on {HOST}:{PORT}")
        while True:
            client_socket, addr = server_socket.accept()
            client_thread = threading.Thread(target=handle_client, args=(client_socket, addr))
            client_thread.daemon = True
            client_thread.start()
    except KeyboardInterrupt:
        print("[SERVER] Server shutting down...")
    except Exception as e:
        print(f"[SERVER] Error: {e}")
    finally:
        server_socket.close()

if __name__ == "__main__":
    start_server()