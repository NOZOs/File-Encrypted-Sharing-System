# client.py - Client-side implementation with OTP
import socket
import json
import os
import hashlib
import base64
import getpass
import re
import time
import uuid
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

# Client configuration
SERVER_HOST = '127.0.0.1'
SERVER_PORT = 8888
CLIENT_STORAGE_PATH = 'client_storage/'
KEYS_PATH = 'client_keys/'

# Ensure directories exist
for directory in [CLIENT_STORAGE_PATH, KEYS_PATH]:
    if not os.path.exists(directory):
        os.makedirs(directory)

# Client state
current_user = None
current_user_id = None

# Cryptography functions
def generate_user_keypair():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    public_key = private_key.public_key()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private_pem, public_pem

def load_private_key(username):
    key_path = os.path.join(KEYS_PATH, f"{username}_private.pem")
    if not os.path.exists(key_path):
        return None
    with open(key_path, 'rb') as f:
        private_pem = f.read()
    private_key = serialization.load_pem_private_key(
        private_pem,
        password=None,
        backend=default_backend()
    )
    return private_key

def encrypt_file(file_path):
    aes_key = os.urandom(32)
    iv = os.urandom(16)
    with open(file_path, 'rb') as f:
        plaintext = f.read()
    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    padded_data = plaintext + (16 - len(plaintext) % 16) * chr(16 - len(plaintext) % 16).encode()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()
    private_key = load_private_key(current_user)
    public_key = private_key.public_key()
    encrypted_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return {
        'encrypted_data': base64.b64encode(ciphertext).decode('utf-8'),
        'encrypted_key': base64.b64encode(encrypted_key).decode('utf-8'),
        'iv': base64.b64encode(iv).decode('utf-8')
    }

def decrypt_file(encrypted_data, encrypted_key, iv, shared_key=None):
    ciphertext = base64.b64decode(encrypted_data)
    iv = base64.b64decode(iv)
    if shared_key:
        aes_key = base64.b64decode(shared_key)
    else:
        encrypted_key = base64.b64decode(encrypted_key)
        private_key = load_private_key(current_user)
        aes_key = private_key.decrypt(
            encrypted_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    padding_length = padded_plaintext[-1]
    plaintext = padded_plaintext[:-padding_length]
    return plaintext

def encrypt_key_for_sharing(aes_key_encrypted_base64, share_with_username):
    # Decrypt the AES key with the owner's private key
    encrypted_key = base64.b64decode(aes_key_encrypted_base64)
    private_key = load_private_key(current_user)
    aes_key = private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    
    # Get the recipient's public key
    response = send_request('get_public_key', {'username': share_with_username})
    if response['status'] != 'success':
        raise ValueError(f"Failed to get public key: {response['message']}")
    recipient_public_key = serialization.load_pem_public_key(
        response['public_key'].encode('utf-8'),
        backend=default_backend()
    )
    
    # Encrypt the AES key with the recipient's public key
    encrypted_key = recipient_public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return base64.b64encode(encrypted_key).decode('utf-8')

def send_request(command, data=None):
    if data is None:
        data = {}
    request = {'command': command, 'data': data}
    try:
        client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client_socket.connect((SERVER_HOST, SERVER_PORT))
        request_json = json.dumps(request).encode('utf-8')
        client_socket.sendall(request_json)
        
        response_data = b""
        while True:
            chunk = client_socket.recv(4096)
            if not chunk:
                break
            response_data += chunk
            try:
                json.loads(response_data.decode('utf-8'))
                break
            except json.JSONDecodeError:
                continue
        
        client_socket.close()
        return json.loads(response_data.decode('utf-8'))
    except json.JSONDecodeError as e:
        print(f"[CLIENT] JSON decode error: {e} - Received: {response_data}")
        return {'status': 'error', 'message': f'JSON decode error: {e}'}
    except Exception as e:
        print(f"[CLIENT] Network error: {e}")
        return {'status': 'error', 'message': f'Network error: {e}'}

# Function to handle OTP input with retry logic
def handle_otp_verification(command, initial_data):
    response = send_request(command, initial_data)
    if response['status'] != 'success':
        print(f"\n{response['message']}")
        return False
    attempts = 3
    while attempts > 0:
        print(f"\nAn OTP has been sent to your email. You have {attempts} attempts remaining.")
        otp = input("Enter OTP: ").strip()
        verify_response = send_request('verify_otp', {
            'username': initial_data['username'],
            'otp': otp,
            'type': command  # 'register', 'login', or 'reset_password'
        })
        if verify_response['status'] == 'success':
            return verify_response
        else:
            attempts -= 1
            print(f"\n{verify_response['message']}")
            if attempts == 0:
                print("Maximum attempts reached. Returning to main menu.")
                return False
    return False

def register():
    print("\n===== User Registration =====")
    username = input("Enter username: ").strip()
    if not username or not re.match(r'^[a-zA-Z0-9_]+$', username):
        print("Username must contain only letters, numbers, and underscores")
        return
    password = getpass.getpass("Enter password: ")
    if len(password) < 8:
        print("Password must be at least 8 characters")
        return
    confirm_password = getpass.getpass("Confirm password: ")
    if password != confirm_password:
        print("Passwords do not match")
        return
    email = input("Enter email: ").strip()
    if not re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', email):
        print("Invalid email address")
        return
    
    private_pem, public_pem = generate_user_keypair()
    with open(os.path.join(KEYS_PATH, f"{username}_private.pem"), 'wb') as f:
        f.write(private_pem)
    with open(os.path.join(KEYS_PATH, f"{username}_public.pem"), 'wb') as f:
        f.write(public_pem)
    
    reg_data = {
        'username': username,
        'password': password,
        'email': email,
        'public_key': public_pem.decode('utf-8')
    }
    result = handle_otp_verification('register', reg_data)
    if result:
        print(f"\n{result['message']}")

def login():
    global current_user, current_user_id
    print("\n===== User Login =====")
    username = input("Enter username: ").strip()
    password = getpass.getpass("Enter password: ")
    
    login_data = {
        'username': username,
        'password': password
    }
    result = handle_otp_verification('login', login_data)
    if result:
        current_user = result['username']
        current_user_id = result['user_id']
        print(f"\nWelcome, {current_user}!")
    else:
        if not result:
            print("\nLogin failed.")

def reset_password():
    print("\n===== Password Reset =====")
    username = input("Enter your username: ").strip()
    email = input("Enter your email: ").strip()
    new_password = getpass.getpass("Enter new password: ")
    if len(new_password) < 8:
        print("Password must be at least 8 characters long")
        return
    confirm_password = getpass.getpass("Confirm new password: ")
    if new_password != confirm_password:
        print("Passwords do not match")
        return
    
    reset_data = {
        'username': username,
        'email': email,
        'new_password': new_password
    }
    result = handle_otp_verification('reset_password', reset_data)
    if result:
        print(f"\n{result['message']}")
    else:
        print("\nPassword reset failed.")

def upload_file():
    if not current_user:
        print("\nYou must be logged in to upload files")
        return
    
    print("\n===== Upload File =====")
    file_path = input("Enter path to file: ").strip()
    if not os.path.exists(file_path):
        print("File not found")
        return
    
    filename = os.path.basename(file_path)
    if '..' in filename or '/' in filename or '\\' in filename:
        print("Invalid filename")
        return
    
    print("Encrypting file...")
    encrypted_data = encrypt_file(file_path)
    
    print("Uploading file to server...")
    response = send_request('upload_file', {
        'user_id': current_user_id,
        'filename': filename,
        'encrypted_data': encrypted_data['encrypted_data'],
        'encrypted_key': encrypted_data['encrypted_key'],
        'iv': encrypted_data['iv']
    })
    print(f"\n{response['message']}")

def list_files():
    if not current_user:
        print("\nYou must be logged in to list files")
        return
    
    print("\n===== Your Files =====")
    response = send_request('list_files', {'user_id': current_user_id})
    if response['status'] != 'success':
        print(f"Error: {response['message']}")
        return
    
    owned_files = response['owned_files']
    if owned_files:
        print("\nYour files:")
        for i, file in enumerate(owned_files):
            print(f"{i+1}. {file['filename']} (ID: {file['id']}) - Uploaded: {file['timestamp']}")
    else:
        print("\nYou have no files")
    
    shared_files = response['shared_files']
    if shared_files:
        print("\nFiles shared with you:")
        for i, file in enumerate(shared_files):
            print(f"{i+1}. {file['filename']} (ID: {file['id']}) - Shared by: {file['shared_by']} on {file['timestamp']}")
    else:
        print("\nNo files have been shared with you")

def download_file():
    if not current_user:
        print("\nYou must be logged in to download files")
        return
    
    print("\n===== Download File =====")
    list_files()
    file_id = input("\nEnter ID of file to download: ").strip()
    try:
        file_id = int(file_id)
    except ValueError:
        print("Invalid file ID")
        return
    
    response = send_request('download_file', {
        'user_id': current_user_id,
        'file_id': file_id
    })
    if response['status'] != 'success':
        print(f"Error: {response['message']}")
        return
    
    print("Decrypting file...")
    if 'shared_key' in response:
        plaintext = decrypt_file(
            response['encrypted_data'],
            None,
            response['iv'],
            shared_key=response['shared_key']
        )
    else:
        plaintext = decrypt_file(
            response['encrypted_data'],
            response['encrypted_key'],
            response['iv']
        )
    
    filename = response['filename']
    save_path = os.path.join(CLIENT_STORAGE_PATH, filename)
    if os.path.exists(save_path):
        base, ext = os.path.splitext(filename)
        save_path = os.path.join(CLIENT_STORAGE_PATH, f"{base}_{uuid.uuid4().hex[:8]}{ext}")
    
    with open(save_path, 'wb') as f:
        f.write(plaintext)
    print(f"\nFile downloaded and decrypted: {save_path}")

def share_file():
    if not current_user:
        print("\nYou must be logged in to share files")
        return
    
    print("\n===== Share File =====")
    print("Your files:")
    response = send_request('list_files', {'user_id': current_user_id})
    if response['status'] != 'success':
        print(f"Error: {response['message']}")
        return
    
    owned_files = response['owned_files']
    if not owned_files:
        print("\nYou have no files to share")
        return
    
    for i, file in enumerate(owned_files):
        print(f"{i+1}. {file['filename']} (ID: {file['id']})")
    
    file_id = input("\nEnter ID of file to share: ").strip()
    try:
        file_id = int(file_id)
    except ValueError:
        print("Invalid file ID")
        return
    
    download_response = send_request('download_file', {
        'user_id': current_user_id,
        'file_id': file_id
    })
    if download_response['status'] != 'success':
        print(f"Error: {download_response['message']}")
        return
    
    share_with = input("Enter username to share with: ").strip()
    try:
        shared_key = encrypt_key_for_sharing(download_response['encrypted_key'], share_with)
    except ValueError as e:
        print(f"Error: {e}")
        return
    
    share_response = send_request('share_file', {
        'user_id': current_user_id,
        'file_id': file_id,
        'share_with': share_with,
        'shared_key': shared_key
    })
    print(f"\n{share_response['message']}")

def delete_file():
    if not current_user:
        print("\nYou must be logged in to delete files")
        return
    
    print("\n===== Delete File =====")
    print("Your files:")
    response = send_request('list_files', {'user_id': current_user_id})
    if response['status'] != 'success':
        print(f"Error: {response['message']}")
        return
    
    owned_files = response['owned_files']
    if not owned_files:
        print("\nYou have no files to delete")
        return
    
    for i, file in enumerate(owned_files):
        print(f"{i+1}. {file['filename']} (ID: {file['id']})")
    
    file_id = input("\nEnter ID of file to delete: ").strip()
    try:
        file_id = int(file_id)
    except ValueError:
        print("Invalid file ID")
        return
    
    confirm = input(f"Are you sure you want to delete this file? (y/n): ").strip().lower()
    if confirm != 'y':
        print("Delete operation cancelled")
        return
    
    delete_response = send_request('delete_file', {
        'user_id': current_user_id,
        'file_id': file_id
    })
    print(f"\n{delete_response['message']}")

def view_logs():
    if not current_user:
        print("\nYou must be logged in to view logs")
        return
    
    print("\n===== Audit Logs =====")
    response = send_request('view_logs', {'user_id': current_user_id})
    if response['status'] != 'success':
        print(f"Error: {response['message']}")
        return
    
    logs = response['logs']
    if not logs:
        print("\nNo logs available")
        return
    
    print("\nRecent activity logs:")
    for log in logs:
        print(f"[{log['timestamp']}] {log['username']} - {log['action']}: {log['details']}")

def logout():
    global current_user, current_user_id
    if not current_user:
        print("\nYou are not logged in")
        return
    
    response = send_request('logout', {'user_id': current_user_id})
    if response['status'] == 'success':
        print(f"\nGoodbye, {current_user}!")
        current_user = None
        current_user_id = None
    else:
        print(f"\nError: {response['message']}")

def main_menu():
    while True:
        print("\n===== Secure Online Storage System =====")
        if current_user:
            print(f"Logged in as: {current_user}")
        else:
            print("Not logged in")
        
        print("\nMenu:")
        print("1. Register")
        print("2. Login")
        print("3. Reset Password")
        if current_user:
            print("4. Upload File")
            print("5. List Files")
            print("6. Download File")
            print("7. Share File")
            print("8. Delete File")
            if current_user == 'admin':
                print("9. View Audit Logs")
            print("0. Logout")
        print("Q. Quit")
        
        choice = input("\nEnter your choice: ").strip().upper()
        if choice == '1':
            register()
        elif choice == '2':
            login()
        elif choice == '3':
            reset_password()
        elif choice == '4' and current_user:
            upload_file()
        elif choice == '5' and current_user:
            list_files()
        elif choice == '6' and current_user:
            download_file()
        elif choice == '7' and current_user:
            share_file()
        elif choice == '8' and current_user:
            delete_file()
        elif choice == '9' and current_user == 'admin':
            view_logs()
        elif choice == '0' and current_user:
            logout()
        elif choice == 'Q':
            if current_user:
                logout()
            print("Goodbye!")
            break
        else:
            print("Invalid choice, please try again")

if __name__ == "__main__":
    print("Starting Secure Online Storage Client...")
    main_menu()