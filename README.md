# Secure Password Vault (CLI)

Terminal password generator (`secrets`) and SQLite credential vault secured with salted PBKDF2-HMAC-SHA256 master password hashing.

## Usage
```bash
# Generate random passwords
python3 main.py generate --length 20 --count 3

# Register vault master account
python3 main.py register -u jaspreet

# Add credential entry (prompts securely)
python3 main.py add -u jaspreet -s github -a user@example.com --auto

# List saved credentials
python3 main.py list -u jaspreet

# Interactive menu
python3 main.py
```
