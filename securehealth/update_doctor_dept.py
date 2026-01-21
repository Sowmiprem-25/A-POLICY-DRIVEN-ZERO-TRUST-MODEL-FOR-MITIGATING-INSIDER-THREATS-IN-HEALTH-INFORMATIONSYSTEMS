
import os
import django

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "securehealth.settings")
django.setup()

from accounts.models import User

def update_doctor():
    try:
        doctor = User.objects.get(username='doctor')
        doctor.department = None
        doctor.save()
        print(f"Successfully updated doctor {doctor.username} department to None (All)")
    except User.DoesNotExist:
        print("Doctor user not found!")

if __name__ == '__main__':
    update_doctor()
