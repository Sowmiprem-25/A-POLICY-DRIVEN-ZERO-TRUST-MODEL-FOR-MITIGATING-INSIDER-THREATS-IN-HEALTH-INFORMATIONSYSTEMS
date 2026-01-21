
import os
import django

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "securehealth.settings")
django.setup()

from django.contrib.auth import get_user_model

User = get_user_model()

users = [
    {'username': 'admin', 'role': 'ADMIN', 'department': 'GENERAL', 'is_superuser': True},
    {'username': 'doctor', 'role': 'DOCTOR', 'department': 'CARDIOLOGY', 'is_superuser': False},
    {'username': 'nurse', 'role': 'NURSE', 'department': 'GENERAL', 'is_superuser': False},
]

password = 'ngp@25'

for u_data in users:
    username = u_data['username']
    try:
        user, created = User.objects.get_or_create(username=username)
        if created:
            print(f"Creating user {username}...")
        else:
            print(f"Updating user {username}...")
        
        user.set_password(password)
        user.role = u_data['role']
        user.department = u_data['department']
        user.is_staff = u_data['is_superuser'] # Admins usually staff
        user.is_superuser = u_data['is_superuser']
        user.save()
        print(f"User {username} successfully configured (Role: {u_data['role']})")
        
    except Exception as e:
        print(f"Error handling user {username}: {e}")

print("All users processed.")
