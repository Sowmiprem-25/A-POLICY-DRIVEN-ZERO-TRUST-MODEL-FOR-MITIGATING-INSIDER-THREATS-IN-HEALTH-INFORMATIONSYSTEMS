
import os
import django
import random
from faker import Faker

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "securehealth.settings")
django.setup()

from patients.models import Patient

fake = Faker('en_IN')

departments = [
    'CARDIOLOGY', 'NEUROLOGY', 'PEDIATRICS', 'GENERAL', 'ORTHOPEDICS'
]

gender_choices = ['Male', 'Female']

# Single word diagnoses
diagnoses_list = [
    'Flu', 'Fever', 'Fracture', 'Migraine', 'Diabetes', 
    'Hypertension', 'Asthma', 'Pneumonia', 'Anemia', 'Arthritis',
    'Bronchitis', 'Gastritis', 'Infection', 'Allergy', 'Sprain'
]

print("Clearing existing patients...")
Patient.objects.all().delete()

print("Generating 50 random patients with phone, address, and single-word diagnosis...")

patients_to_create = []

for _ in range(50):
    name = fake.name()
    age = random.randint(1, 90)
    gender = random.choice(gender_choices)
    department = random.choice(departments)
    diagnosis = random.choice(diagnoses_list)
    phone = fake.phone_number()[:15]
    address = fake.address()
    
    patient = Patient(
        name=name,
        age=age,
        gender=gender,
        department=department,
        diagnosis=diagnosis,
        phone_number=phone,
        address=address
    )
    patients_to_create.append(patient)

Patient.objects.bulk_create(patients_to_create)

print(f"Successfully created {len(patients_to_create)} patients.")
