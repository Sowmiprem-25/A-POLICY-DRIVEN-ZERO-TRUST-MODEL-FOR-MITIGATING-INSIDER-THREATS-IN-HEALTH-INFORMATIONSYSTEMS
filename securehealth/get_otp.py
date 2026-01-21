
import os
import django
import pyotp
import time

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "securehealth.settings")
django.setup()

from django.contrib.auth import get_user_model

User = get_user_model()

usernames = ['admin', 'doctor', 'nurse']

print(f"{'Username':<15} | {'OTP':<10} | {'Secret':<35}")
print("-" * 65)

for username in usernames:
    try:
        user = User.objects.get(username=username)
        if not user.totp_secret:
            user.generate_totp_secret()
            # Reload to ensure we have the saved secret if needed, though the method updates the instance
            print(f"Generated new secret for {username}")
        
        totp = pyotp.TOTP(user.totp_secret)
        current_otp = totp.now()
        print(f"{username:<15} | {current_otp:<10} | {user.totp_secret:<35}")
        
    except User.DoesNotExist:
        print(f"{username:<15} | {'NOT FOUND':<10} | {'-'*35}")
    except Exception as e:
        print(f"Error for {username}: {e}")

print("\n(Note: These OTPs are valid for 30 seconds)")
