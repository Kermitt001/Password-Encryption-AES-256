import secrets
import string

def generate_password(length: int = 16, use_symbols: bool = True, use_numbers: bool = True) -> str:
    chars = string.ascii_letters
    if use_numbers:
        chars += string.digits
    if use_symbols:
        chars += string.punctuation

    while True:
        password = ''.join(secrets.choice(chars) for _ in range(length))
        # Ensure minimal complexity rules
        if (any(c.islower() for c in password)
                and any(c.isupper() for c in password)
                and (not use_numbers or any(c.isdigit() for c in password))
                and (not use_symbols or any(c in string.punctuation for c in password))):
            return password
