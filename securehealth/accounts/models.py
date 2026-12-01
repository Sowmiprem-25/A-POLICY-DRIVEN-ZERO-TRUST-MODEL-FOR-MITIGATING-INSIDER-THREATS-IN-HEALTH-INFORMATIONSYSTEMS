from django.contrib.auth.models import AbstractUser
from django.db import models
import pyotp

class User(AbstractUser):
    ROLE_CHOICES = (
        ('ADMIN', 'Admin'),
        ('DOCTOR', 'Doctor'),
        ('NURSE', 'Nurse'),
        ('LAB_TECH', 'Lab Technician'),
        ('RADIOLOGIST', 'Radiologist'),
        ('BILLING', 'Billing Officer'),
    )
    
    DEPARTMENT_CHOICES = (
        ('CARDIOLOGY', 'Cardiology'),
        ('NEUROLOGY', 'Neurology'),
        ('PEDIATRICS', 'Pediatrics'),
        ('ORTHOPEDICS', 'Orthopedics'),
        ('DERMATOLOGY', 'Dermatology'),
        ('ONCOLOGY', 'Oncology'),
        ('RADIOLOGY', 'Radiology'),
        ('PSYCHIATRY', 'Psychiatry'),
        ('PULMONOLOGY', 'Pulmonology'),
        ('GENERAL', 'General Medicine'),
    )

    AVATAR_CHOICES = (
        ('INITIALS', 'Initials Badge'),
        ('DOCTOR', 'Stethoscope'),
        ('NURSE', 'Medical Care'),
        ('SHIELD', 'Zero Trust Shield'),
        ('HEART', 'Cardiology Heart'),
        ('BRAIN', 'Neurology Brain'),
    )

    THEME_CHOICES = (
        ('light', 'Light'),
        ('glass', 'Glass'),
        ('dark', 'Dark'),
    )

    role = models.CharField(max_length=20, choices=ROLE_CHOICES, default='NURSE')
    department = models.CharField(max_length=50, choices=DEPARTMENT_CHOICES, blank=True, null=True)
    totp_secret = models.CharField(max_length=32, blank=True, null=True)
    mfa_enrolled = models.BooleanField(default=False)
    avatar = models.CharField(max_length=20, choices=AVATAR_CHOICES, default='INITIALS')
    theme = models.CharField(max_length=10, choices=THEME_CHOICES, default='glass')

    def get_avatar_badge(self):
        """Return an icon or user initials for the selected avatar preset."""
        icons = {
            'DOCTOR': '🩺',
            'NURSE': '⚕️',
            'SHIELD': '🛡️',
            'HEART': '❤️',
            'BRAIN': '🧠',
        }
        if self.avatar in icons:
            return icons[self.avatar]
        return (self.username[:2] or 'U').upper()

    def generate_totp_secret(self):
        if not self.totp_secret:
            self.totp_secret = pyotp.random_base32()
            self.save()
        return self.totp_secret

    def get_totp_uri(self):
        """Return the otpauth:// provisioning URI for Google Authenticator."""
        secret = self.generate_totp_secret()
        return pyotp.TOTP(secret).provisioning_uri(
            name=self.email or self.username,
            issuer_name="SecureHealth",
        )
        
    def verify_totp(self, token):
        if not self.totp_secret:
            return False
        totp = pyotp.TOTP(self.totp_secret)
        return totp.verify(token, valid_window=1)

    def __str__(self):
        return f"{self.username} ({self.get_role_display()})"
