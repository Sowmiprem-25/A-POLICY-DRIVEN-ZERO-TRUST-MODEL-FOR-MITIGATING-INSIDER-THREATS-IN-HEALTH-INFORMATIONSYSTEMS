import os
import django
import random
from datetime import timedelta
from django.utils import timezone

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "securehealth.settings")
django.setup()

from lab.models import LabTest

def shuffle_dates():
    print("Shuffling lab test dates...")
    tests = LabTest.objects.all()
    count = 0
    for test in tests:
        # Random date within last 60 days
        days_ago = random.randint(0, 60)
        random_date = timezone.now() - timedelta(days=days_ago, hours=random.randint(0, 23), minutes=random.randint(0, 59))
        
        # We must use .update() because save() won't touch auto_now_add fields
        LabTest.objects.filter(pk=test.pk).update(created_at=random_date)
        
        # If completed, ensure it's after created_at
        if test.status == 'COMPLETED':
            completion_delay = random.randint(1, 48) # 1 to 48 hours later
            completed_date = random_date + timedelta(hours=completion_delay)
            LabTest.objects.filter(pk=test.pk).update(completed_at=completed_date)
            
        count += 1
        
    print(f"Successfully shuffled dates for {count} lab tests.")

if __name__ == '__main__':
    shuffle_dates()
