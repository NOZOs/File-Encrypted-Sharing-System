# File Encrypted Sharing System

A secure file sharing system built with Python that implements end-to-end encryption and user authentication with OTP verification.

## 📋 Table of Contents
- [Features](#features)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Configuration](#configuration)
- [Usage](#usage)
- [Troubleshooting](#troubleshooting)
- [Contributors](#contributors)
- [License](#license)

## ✨ Features
- 🔐 End-to-end file encryption
- 👤 User registration and authentication
- 🔑 Administrator access control
- 📧 OTP (One-Time Password) email verification
- 🖥️ Client-server architecture
- 📁 Secure file sharing

## 🔧 Prerequisites
- Python 3.7 or higher
- Internet connection (for OTP email verification)
- Email account for administrator setup

## 🚀 Installation

### Step 1: Install Python
1. Download and install Python from [https://www.python.org/downloads/](https://www.python.org/downloads/)
2. Follow the installation instructions for your operating system
3. Verify installation by running:
   ```bash
   python --version
   ```

### Step 2: Install Required Dependencies
1. Navigate to the project directory:
   ```bash
   cd path/to/COMP3334-File-Encrypted-Sharing-System
   ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## ⚙️ Configuration

### Administrator Account Setup
If you wish to log in as an administrator:

1. Open `server.py`
2. Navigate to **Line 83**
3. Replace `"admin@example.com"` with your preferred email address
4. Save the file

**Administrator Credentials:**
- Username: `admin`
- Password: `admin_password`
- OTP will be sent to the configured email address

⚠️ **Important:** If you make this change after initializing the database, ensure you remove the previous database before reinitializing it.

## 🎯 Usage

### Starting the Application

#### Method 1: Command Line
1. **Start the Server:**
   ```bash
   python server.py
   ```

2. **Start the Client** (in a new terminal):
   ```bash
   python client.py
   ```

#### Method 2: Direct Execution
- Double-click `server.py` to start the server
- Double-click `client.py` to start the client

### User Registration
Regular users can register directly through the application interface without any additional configuration.

## 🔍 Troubleshooting

### OTP Email Issues
The OTP email verification system works correctly. However, due to email service providers' security policies, verification emails may land in:
- 📧 Spam folder
- 🗑️ Junk folder  
- 📰 Promotions folder

**Please check all folders carefully** to locate the verification email.

### Common Issues
- **Python not found:** Ensure Python is properly installed and added to your system PATH
- **Dependencies not installing:** Try upgrading pip with `pip install --upgrade pip`
- **Database issues:** Remove existing database files and restart the server

## 👥 Contributors

This project was developed by:

- **22110227D** - Ip Kwan Yi
- **22082293D** - Kedia Pranav  
- **24024291D** - Ko Chun Hei

## 📝 License

This project is part of COMP3334 coursework of HKpolyu.

---

For any issues or questions, please refer to the troubleshooting section or contact the development team.
