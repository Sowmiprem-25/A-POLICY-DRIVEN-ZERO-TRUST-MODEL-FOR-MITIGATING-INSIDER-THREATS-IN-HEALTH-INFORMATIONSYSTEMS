
import os
import django
import random
from datetime import timedelta
from django.utils import timezone

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "securehealth.settings")
django.setup()

from patients.models import Patient
from billing.models import Invoice

def populate():
    print("Populating billing invoices...")
    
    patients = list(Patient.objects.all())
    if not patients:
        print("No patients found! run populate_patients.py first.")
        return

    descriptions = [
        'General Consultation', 'Cardiology Checkup', 'Blood Test', 'MRI Scan',
        'X-Ray', 'Prescription Medication', 'Physical Therapy', 'Emergency Room Visit',
        'Surgery (Minor)', 'Follow-up Appointment'
    ]
    
    statuses = ['UNPAID', 'PAID', 'OVERDUE']
    
    count = 0
    for _ in range(30):
        patient = random.choice(patients)
        description = random.choice(descriptions)
        status = random.choice(statuses)
        amount = random.randint(500, 50000)
        
        # Random issue date in the past 90 days
        days_ago = random.randint(0, 90)
        issue_date = timezone.now().date() - timedelta(days=days_ago)
        
        # Due date is 30 days after issue date
        due_date = issue_date + timedelta(days=30)
        
        invoice = Invoice.objects.create(
            patient=patient,
            amount=amount,
            description=description,
            status=status,
            # issue_date will be auto_now_add, so we need to update it after creation if we want to override
            due_date=due_date
        )
        
        # Manually update issue_date because auto_now_add prevents setting it on create
        Invoice.objects.filter(pk=invoice.pk).update(issue_date=issue_date)
        
        count += 1

    print(f"Successfully added {count} invoices.")

if __name__ == '__main__':
    populate()
