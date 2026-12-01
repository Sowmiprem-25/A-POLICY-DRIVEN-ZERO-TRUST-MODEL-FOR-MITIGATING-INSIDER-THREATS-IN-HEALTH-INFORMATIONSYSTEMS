from django.db import models
from django.conf import settings

class Patient(models.Model):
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

    GENDER_CHOICES = (
        ('Male', 'Male'),
        ('Female', 'Female'),
    )

    name = models.CharField(max_length=100)
    age = models.IntegerField()
    gender = models.CharField(max_length=10, choices=GENDER_CHOICES)
    phone_number = models.CharField(max_length=15, default='')
    address = models.TextField(default='')
    department = models.CharField(max_length=50, choices=DEPARTMENT_CHOICES)
    diagnosis = models.CharField(max_length=100)

    def __str__(self):
        return f"{self.name} ({self.department})"

