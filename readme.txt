1.Install Python
Download and install Python from https://www.python.org/downloads/
Follow the installation instructions for your operating system.
Verify installation by running python --version in a terminal or command prompt.

2.Install Required Dependencies
Navigate to the project directory containing requirements.txt:
Open a terminal or command prompt.
Run: cd path/to/project/folder
Install dependencies by executing: pip install -r requirements.txt

3.If you wish to register as a user, you can simply run the program as normal. However, if you wish to log in as an administrator, you will have to amend Line 83 of server.py and switch out "admin@example.com" for the email address that you wish to link to the administrator account. 
Thus, your username will be "admin", password will be "admin_password", with the OTP being sent to your mentioned email address.
If you make this change after initialising the database, ensure you remove the previous database before reinitialising it.

4.Start the Server
In a terminal, navigate to the project directory.
Run the server script: python server.py
Or double click the file

5.Start the Client
In a new terminal, navigate to the project directory.
Run the client script: python client.py
Or double click the file

6.OTP
The OTP email verification system works correctly. 
However, due to email service providers' security policies, verification emails may land in your Spam, Junk, or Promotions folder. 
Please check all folders carefully to locate the email.