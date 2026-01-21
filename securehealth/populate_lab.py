
import os
import django
import random
from datetime import timedelta
from django.utils import timezone

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "securehealth.settings")
django.setup()

from patients.models import Patient
from lab.models import LabTest
from accounts.models import User

def populate():
    print("Populating lab tests...")
    
    patients = list(Patient.objects.all())
    if not patients:
        print("No patients found! run populate_patients.py first.")
        return

    # Try to find a doctor
    doctor = User.objects.filter(role='DOCTOR').first()
    
    test_types = [
        'Complete Blood Count (CBC)', 'Lipid Panel', 'Liver Function Test', 
        'Thyroid Panel', 'Urinalysis', 'Hemoglobin A1c', 'Metabolic Panel'
    ]
    
    statuses = ['PENDING', 'COMPLETED', 'CANCELLED']
    
    count = 0
    for _ in range(20):
        patient = random.choice(patients)
        test_name = random.choice(test_types)
        status = random.choice(statuses)
        
        result_data = ""
        completed_at = None
        
        if status == 'COMPLETED':
            result_data = f"Normal range. {random.randint(10, 200)} units."
            completed_at = timezone.now() - timedelta(days=random.randint(0, 30))
        
        test_obj = LabTest.objects.create(
            patient=patient,
            test_name=test_name,
            requested_by=doctor,
            status=status,
            result_data=result_data,
            completed_at=completed_at
        )
        
        # Manually update created_at to a random past date
        days_ago = random.randint(0, 60)
        random_created = timezone.now() - timedelta(days=days_ago, hours=random.randint(0, 23))
        LabTest.objects.filter(pk=test_obj.pk).update(created_at=random_created)
        
        if status == 'COMPLETED':
             LabTest.objects.filter(pk=test_obj.pk).update(completed_at=random_created + timedelta(hours=random.randint(1, 48)))

        count += 1

    print(f"Successfully added {count} lab tests.")

if __name__ == '__main__':
    populate()
