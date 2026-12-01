from datetime import timedelta
from decimal import Decimal
from django.core.management.base import BaseCommand
from django.utils import timezone
from access_control.risk_engine import ensure_default_policies
from accounts.models import User
from billing.models import Invoice
from imaging.models import ImagingStudy
from lab.models import LabTest
from patients.models import Patient


DEPARTMENT_PROFILES = {
    'CARDIOLOGY': {
        'doctor_user': 'dr_cardiology',
        'diagnoses': ['Hypertension', 'Atrial Fibrillation', 'Coronary Artery Disease', 'Heart Murmur'],
        'lab_tests': ['Troponin-I Panel', 'Lipid Profile', 'BNP Cardiac Marker', 'ECG Electrolyte Check', 'Coagulation PT/INR'],
        'modality': 'ULTRASOUND',
        'body_parts': ['Heart (Echocardiogram)', 'Carotid Artery', 'Aortic Root', 'Coronary Doppler', 'Pericardium'],
        'billing_desc': 'Cardiology Consultation & ECG',
    },
    'NEUROLOGY': {
        'doctor_user': 'dr_neurology',
        'diagnoses': ['Chronic Migraine', 'Focal Epilepsy', 'Peripheral Neuropathy', 'Post-Stroke Recovery'],
        'lab_tests': ['CSF Protein Panel', 'Nerve Conduction Assay', 'Serum B12 & Folate', 'Autoimmune Neuro Panel', 'Anti-Epileptic Drug Level'],
        'modality': 'MRI',
        'body_parts': ['Brain', 'Cervical Spine', 'Cerebral Angiogram', 'Lumbar Plexus', 'Brainstem'],
        'billing_desc': 'Neurology MRI & Specialist Review',
    },
    'PEDIATRICS': {
        'doctor_user': 'dr_pediatrics',
        'diagnoses': ['Seasonal Bronchitis', 'Pediatric Asthma', 'Acute Tonsillitis', 'Growth Monitoring'],
        'lab_tests': ['Pediatric CBC', 'CRP Inflammatory Panel', 'Throat Culture', 'Serum Ferritin', 'Vitamin D Assay'],
        'modality': 'XRAY',
        'body_parts': ['Chest (Pediatric)', 'Sinus Series', 'Wrist Bone Age', 'Upper Airway', 'Rib Cage'],
        'billing_desc': 'Pediatric Care & Immunization Visit',
    },
    'ORTHOPEDICS': {
        'doctor_user': 'dr_orthopedics',
        'diagnoses': ['ACL Tear', 'Lumbar Disc Herniation', 'Osteoarthritis', 'Radial Fracture'],
        'lab_tests': ['Serum Calcium', 'Alkaline Phosphatase', 'Uric Acid Panel', 'Rheumatoid Factor', 'ESR & CRP'],
        'modality': 'XRAY',
        'body_parts': ['Right Knee', 'Lumbar Spine', 'Left Wrist', 'Shoulder Joint', 'Hip Pelvis'],
        'billing_desc': 'Orthopedic Fracture & Rehab Care',
    },
    'DERMATOLOGY': {
        'doctor_user': 'dr_dermatology',
        'diagnoses': ['Plaque Psoriasis', 'Atopic Dermatitis', 'Contact Urticaria', 'Seborrheic Eczema'],
        'lab_tests': ['Total IgE Allergy Panel', 'Skin Scraping KOH', 'ANA Autoimmune Screen', 'Fungal Culture', 'Biopsy Histopathology'],
        'modality': 'ULTRASOUND',
        'body_parts': ['Subcutaneous Lesion', 'Lymph Node Basin', 'Dermal Thickness Scan', 'Scalp Follicle', 'Soft Tissue'],
        'billing_desc': 'Dermatology Biopsy & Therapy',
    },
    'ONCOLOGY': {
        'doctor_user': 'dr_oncology',
        'diagnoses': ['Stage I Lymphoma', 'Breast Carcinoma Follow-up', 'Thyroid Nodule', 'Colorectal Screening'],
        'lab_tests': ['CEA Tumor Marker', 'CA-125 Assay', 'LDH & CBC Differential', 'Liver Function Panel', 'Thyroglobulin Screen'],
        'modality': 'CT',
        'body_parts': ['Thorax & Abdomen', 'Pelvic Staging', 'Neck & Thyroid', 'Mediastinum', 'Hepatic Contrast'],
        'billing_desc': 'Oncology Staging & Chemo Cycle',
    },
    'RADIOLOGY': {
        'doctor_user': 'dr_radiology',
        'diagnoses': ['Pulmonary Nodule Review', 'Abdominal Mass Workup', 'Cranial Sinusitis', 'Renal Calculi'],
        'lab_tests': ['Serum Creatinine (Contrast)', 'eGFR Renal Panel', 'D-Dimer Assay', 'Amylase & Lipase', 'Urinalysis'],
        'modality': 'CT',
        'body_parts': ['Full Abdomen', 'Paranasal Sinuses', 'KUB Renal Tract', 'High-Res Thorax', 'Cranial Vault'],
        'billing_desc': 'Diagnostic Contrast CT Scan',
    },
    'PSYCHIATRY': {
        'doctor_user': 'dr_psychiatry',
        'diagnoses': ['Generalized Anxiety', 'Insomnia Disorder', 'Major Depressive Episode', 'Stress Burnout'],
        'lab_tests': ['TSH Thyroid Screen', 'Serum Lithium Level', 'Liver Enzyme AST/ALT', 'Vitamin B12 Panel', 'Toxicology Screen'],
        'modality': 'MRI',
        'body_parts': ['Cranial Baseline', 'Prefrontal Cortex', 'Hippocampal Volume', 'Temporal Lobe', 'Pituitary'],
        'billing_desc': 'Psychiatric Evaluation & Counseling',
    },
    'PULMONOLOGY': {
        'doctor_user': 'dr_pulmonology',
        'diagnoses': ['COPD Management', 'Bronchial Asthma', 'Community Pneumonia', 'Sleep Apnea'],
        'lab_tests': ['Arterial Blood Gas', 'Sputum Culture', 'Alpha-1 Antitrypsin', 'Procalcitonin', 'Peak Flow Blood Panel'],
        'modality': 'XRAY',
        'body_parts': ['Chest PA View', 'Chest Lateral', 'Bronchial Tree', 'Diaphragm', 'Pleural Space'],
        'billing_desc': 'Pulmonary Function & Oxygen Therapy',
    },
    'GENERAL': {
        'doctor_user': 'dr_general',
        'diagnoses': ['Type 2 Diabetes', 'Viral Pyrexia', 'Iron Deficiency Anemia', 'Annual Wellness Check'],
        'lab_tests': ['HbA1c Glycemic Panel', 'Comprehensive Metabolic', 'Complete Blood Count', 'Fasting Blood Glucose', 'Iron & TIBC'],
        'modality': 'ULTRASOUND',
        'body_parts': ['Abdomen & Pelvis', 'Hepatobiliary', 'Renal Ultrasound', 'Spleen & Pancreas', 'Thyroid Gland'],
        'billing_desc': 'General Medicine Comprehensive Visit',
    },
}

FIRST_NAMES = [
    'Aarav', 'Priya', 'Karthik', 'Divya', 'Vikram', 'Ananya', 'Rohan', 'Sneha',
    'Arjun', 'Meera', 'Siddharth', 'Kavya', 'Nikhil', 'Pooja', 'Rahul', 'Nandini',
    'Surya', 'Keerthi', 'Aditya', 'Harini',
]
LAST_NAMES = [
    'Sharma', 'Nair', 'Reddy', 'Krishnan', 'Patel', 'Iyer', 'Verma', 'Menon',
    'Subramanian', 'Kumar',
]


class Command(BaseCommand):
    help = 'Seed DOCTOR, NURSE, 10 specialist doctors (password ngp@25), 200 patients, 50 lab tests, 50 imaging studies, and 50 invoices.'

    def handle(self, *args, **options):
        ensure_default_policies()

        # 1. Ensure shared DOCTOR, NURSE, Lab, Imaging, and Billing accounts exist with password ngp@25
        staff_accounts = (
            ('DOCTOR', 'DOCTOR'),
            ('NURSE', 'NURSE'),
            ('Lab', 'LAB_TECH'),
            ('Imaging', 'RADIOLOGIST'),
            ('Billing', 'BILLING'),
        )
        for uname, role_val in staff_accounts:
            user_obj, _ = User.objects.get_or_create(
                username=uname,
                defaults={
                    'role': role_val,
                    'email': f'{uname.lower()}@securehealth.local',
                    'is_active': True,
                },
            )
            user_obj.username = uname
            user_obj.role = role_val
            user_obj.set_password('ngp@25')
            user_obj.save()

        # 2. Ensure 10 department-specific doctors exist (password: ngp@25)
        dept_doctors = {}
        for dept_code, info in DEPARTMENT_PROFILES.items():
            doc_uname = info['doctor_user']
            doc, _ = User.objects.get_or_create(
                username=doc_uname,
                defaults={
                    'role': 'DOCTOR',
                    'department': dept_code,
                    'email': f'{doc_uname}@securehealth.local',
                },
            )
            doc.role = 'DOCTOR'
            doc.department = dept_code
            doc.set_password('ngp@25')
            doc.save()
            dept_doctors[dept_code] = doc

        # 3. Seed 200 patients (20 per department across 10 departments)
        dept_codes = list(DEPARTMENT_PROFILES.keys())
        for d_idx, dept_code in enumerate(dept_codes):
            info = DEPARTMENT_PROFILES[dept_code]
            existing_count = Patient.objects.filter(department=dept_code).count()
            needed = max(0, 20 - existing_count)
            for i in range(existing_count, existing_count + needed):
                fname = FIRST_NAMES[i % len(FIRST_NAMES)]
                lname = LAST_NAMES[(d_idx + i) % len(LAST_NAMES)]
                full_name = f"{fname} {lname} ({dept_code[:3]}-{i + 1:02d})"
                age = 22 + ((d_idx * 7 + i * 3) % 58)
                gender = 'Male' if (i + d_idx) % 2 == 0 else 'Female'
                phone = f"98{(d_idx * 10000000 + i * 12345 + 1000000):08d}"[:10]
                diagnosis = info['diagnoses'][i % len(info['diagnoses'])]

                Patient.objects.create(
                    name=full_name,
                    age=age,
                    gender=gender,
                    phone_number=phone,
                    address=f"{10 + i} Medical Enclave, Ward {d_idx + 1}, Coimbatore",
                    department=dept_code,
                    diagnosis=diagnosis,
                )

        # 4. Seed 50 Lab Tests, 50 Imaging Studies, and 50 Billing Invoices (5 per department)
        today = timezone.localdate()
        lab_statuses = ['COMPLETED', 'PENDING', 'COMPLETED', 'PENDING', 'CANCELLED']
        img_statuses = ['REVIEWED', 'COMPLETED', 'SCHEDULED', 'REVIEWED', 'COMPLETED']
        inv_statuses = ['PAID', 'UNPAID', 'OVERDUE', 'PAID', 'UNPAID']

        for d_idx, dept_code in enumerate(dept_codes):
            info = DEPARTMENT_PROFILES[dept_code]
            dept_patients = list(Patient.objects.filter(department=dept_code).order_by('id')[:5])
            if not dept_patients:
                continue

            # Top up Lab Tests to 5 per department (= 50 total)
            lab_existing = LabTest.objects.filter(patient__department=dept_code).count()
            for j in range(lab_existing, 5):
                pat = dept_patients[j % len(dept_patients)]
                st = lab_statuses[j % len(lab_statuses)]
                LabTest.objects.create(
                    patient=pat,
                    test_name=info['lab_tests'][j % len(info['lab_tests'])],
                    requested_by=dept_doctors[dept_code],
                    result_data='Within normal reference range' if st == 'COMPLETED' else 'Awaiting lab verification',
                    status=st,
                )

            # Top up Imaging Studies to 5 per department (= 50 total)
            img_existing = ImagingStudy.objects.filter(patient__department=dept_code).count()
            for j in range(img_existing, 5):
                pat = dept_patients[j % len(dept_patients)]
                st = img_statuses[j % len(img_statuses)]
                ImagingStudy.objects.create(
                    patient=pat,
                    modality=info['modality'],
                    body_part=info['body_parts'][j % len(info['body_parts'])],
                    ordered_by=dept_doctors[dept_code],
                    findings='No acute abnormality noted' if st == 'REVIEWED' else 'Queued for radiologist review',
                    status=st,
                )

            # Top up Billing Invoices to 5 per department (= 50 total)
            inv_existing = Invoice.objects.filter(patient__department=dept_code).count()
            for j in range(inv_existing, 5):
                pat = dept_patients[j % len(dept_patients)]
                st = inv_statuses[j % len(inv_statuses)]
                amount = Decimal(str(1250 + d_idx * 350 + j * 425))
                due_offset = -5 if st == 'OVERDUE' else 15
                Invoice.objects.create(
                    patient=pat,
                    amount=amount,
                    description=f"{info['billing_desc']} #{j + 1}",
                    status=st,
                    due_date=today + timedelta(days=due_offset),
                )

        self.stdout.write(
            self.style.SUCCESS(
                f"Seed complete -> Patients: {Patient.objects.count()}, "
                f"LabTests: {LabTest.objects.count()}, "
                f"ImagingStudies: {ImagingStudy.objects.count()}, "
                f"Invoices: {Invoice.objects.count()}"
            )
        )
