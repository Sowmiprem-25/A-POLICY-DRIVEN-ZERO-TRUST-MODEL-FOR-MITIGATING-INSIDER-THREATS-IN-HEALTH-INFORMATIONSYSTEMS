from django.contrib.auth.models import AbstractUser
from django.db import models
import pyotp

class User(AbstractUser):
    ROLE_CHOICES = (
        ('ADMIN', 'Admin'),
        ('DOCTOR', 'Doctor'),
        ('NURSE', 'Nurse'),
    )
    
    DEPARTMENT_CHOICES = (
        ('CARDIOLOGY', 'Cardiology'),
        ('NEUROLOGY', 'Neurology'),
        ('PEDIATRICS', 'Pediatrics'),
        ('GENERAL', 'General'),
        ('ORTHOPEDICS', 'Orthopedics'),
    )

    role = models.CharField(max_length=20, choices=ROLE_CHOICES, default='NURSE')
    department = models.CharField(max_length=50, choices=DEPARTMENT_CHOICES, blank=True, null=True)
    totp_secret = models.CharField(max_length=32, blank=True, null=True)

    def generate_totp_secret(self):
        if not self.totp_secret:
            self.totp_secret = pyotp.random_base32()
            self.save()
        return self.totp_secret
        
    def verify_totp(self, token):
        if not self.totp_secret:
            return False
        totp = pyotp.TOTP(self.totp_secret)
        return totp.verify(token)

    def __str__(self):
        return f"{self.username} ({self.get_role_display()})"
