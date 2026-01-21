
import os
import django
from prettytable import PrettyTable

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "securehealth.settings")
django.setup()

from patients.models import Patient

patients = Patient.objects.all().order_by('-id')[:50]

table = PrettyTable()
table.field_names = ["Name", "Gender", "Phone", "Diagnosis", "Address (Short)"]

for p in patients:
    addr_short = (p.address[:20] + '..') if len(p.address) > 20 else p.address
    table.add_row([
        p.name[:20], 
        p.gender, 
        p.phone_number, 
        p.diagnosis, 
        addr_short
    ])

print(table)
print(f"\nTotal Patients: {Patient.objects.count()}")
