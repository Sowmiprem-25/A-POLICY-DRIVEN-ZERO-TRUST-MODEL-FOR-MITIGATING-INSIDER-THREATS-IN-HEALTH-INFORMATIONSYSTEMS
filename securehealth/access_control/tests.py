import hashlib
from django.test import Client, TestCase
from django.urls import reverse
from accounts.models import User
from audit.models import AuditLog
from patients.models import Patient
from access_control.models import TrustedDevice
from access_control.policies import PolicyEngine
from access_control.risk_engine import RiskScoringEngine, classify_network_location
from access_control.simulator import evaluate_synthetic_dataset, run_zero_trust_simulations


class ZeroTrustFrameworkTests(TestCase):
    def setUp(self):
        self.admin = User.objects.create_user(
            username='admin_test', password='Password@123', role='ADMIN'
        )
        self.doctor = User.objects.create_user(
            username='doc_cardio', password='Password@123', role='DOCTOR', department='CARDIOLOGY'
        )
        self.nurse = User.objects.create_user(
            username='nurse_test', password='Password@123', role='NURSE', department='CARDIOLOGY'
        )
        self.cardio_patient = Patient.objects.create(
            name='Alice', age=40, gender='Female', phone_number='1112223333',
            address='A', department='CARDIOLOGY', diagnosis='Arrhythmia',
        )
        self.neuro_patient = Patient.objects.create(
            name='Bob', age=50, gender='Male', phone_number='4445556666',
            address='B', department='NEUROLOGY', diagnosis='Migraine',
        )
        self.ua = 'Mozilla/5.0 TestBrowser'
        self.fp = hashlib.sha256(f"{self.ua}|".encode('utf-8')).hexdigest()[:32]

    def test_risk_scoring_bands(self):
        low = RiskScoringEngine.evaluate(
            self.doctor, 'VIEW', 'PATIENT', 'EHR_SEGMENT',
            overrides={'hour': 11, 'device_status': 'TRUSTED', 'failed_logins': 0, 'burst_count': 1},
        )
        self.assertEqual(low['risk_level'], 'LOW')
        self.assertEqual(low['decision'], 'ALLOW')

        medium = RiskScoringEngine.evaluate(
            self.doctor, 'VIEW', 'IMAGING', 'IMAGING_SEGMENT',
            overrides={'hour': 23, 'device_status': 'UNVERIFIED', 'failed_logins': 0, 'burst_count': 2},
        )
        self.assertEqual(medium['risk_level'], 'MEDIUM')
        self.assertEqual(medium['decision'], 'CHALLENGE')

        high = RiskScoringEngine.evaluate(
            self.doctor, 'EXPORT', 'PATIENT', 'EHR_SEGMENT',
            overrides={'hour': 2, 'device_status': 'COMPROMISED', 'burst_count': 30, 'alerts_count': 2},
        )
        self.assertEqual(high['risk_level'], 'HIGH')
        self.assertEqual(high['decision'], 'BLOCK')

    def test_abac_and_microsegmentation(self):
        self.assertFalse(PolicyEngine.check_access(self.nurse, 'VIEW', 'BILLING')[0])
        self.assertFalse(PolicyEngine.check_access(self.nurse, 'VIEW', 'AUDIT')[0])
        self.assertTrue(PolicyEngine.check_access(self.doctor, 'VIEW', 'PATIENT', self.cardio_patient)[0])
        self.assertFalse(PolicyEngine.check_access(self.doctor, 'VIEW', 'PATIENT', self.neuro_patient)[0])

    def test_middleware_enforces_segments_and_object_abac(self):
        TrustedDevice.objects.create(
            user=self.doctor,
            device_fingerprint=self.fp,
            device_name='Test Browser',
            status='TRUSTED',
        )
        client = Client(HTTP_USER_AGENT=self.ua)
        client.force_login(self.doctor)
        session = client.session
        session['is_mfa_verified'] = True
        session.save()

        # Doctor allowed Cardiology patient before accumulating denials, denied Neurology patient
        self.assertEqual(client.get(reverse('patient_detail', args=[self.cardio_patient.id])).status_code, 200)
        self.assertEqual(client.get(reverse('patient_detail', args=[self.neuro_patient.id])).status_code, 403)

        # Doctor cannot access Billing or Audit segments
        self.assertEqual(client.get(reverse('invoice_list')).status_code, 403)
        self.assertEqual(client.get(reverse('audit_dashboard')).status_code, 403)

    def test_compromised_device_blocks_high_risk_export(self):
        TrustedDevice.objects.create(
            user=self.admin,
            device_fingerprint=self.fp,
            device_name='Compromised Endpoint',
            status='COMPROMISED',
        )
        for i in range(26):
            AuditLog.objects.create(
                actor=self.admin, action='VIEW', resource='PATIENT',
                segment='EHR_SEGMENT', outcome='ALLOWED',
            )
        client = Client(HTTP_USER_AGENT=self.ua)
        client.force_login(self.admin)
        session = client.session
        session['is_mfa_verified'] = True
        session.save()

        resp = client.get(reverse('patient_export'))
        self.assertEqual(resp.status_code, 403)
        self.assertTrue(AuditLog.objects.filter(actor=self.admin, outcome='BLOCKED').exists())

    def test_simulation_suite_passes_all_paper_scenarios(self):
        output = run_zero_trust_simulations()
        self.assertEqual(output['metrics']['passed_count'], output['metrics']['total_count'])
        self.assertEqual(output['metrics']['accuracy'], 100.0)

    def test_login_form_department_enforcement(self):
        from accounts.forms import LoginForm

        shared_doc = User.objects.create_user(username='DOCTOR', password='ngp@25', role='DOCTOR')
        form_missing = LoginForm(data={'username': 'DOCTOR', 'password': 'ngp@25', 'department': ''})
        self.assertFalse(form_missing.is_valid())

        form_ok = LoginForm(data={'username': 'DOCTOR', 'password': 'ngp@25', 'department': 'ONCOLOGY'})
        self.assertTrue(form_ok.is_valid())
        self.assertEqual(form_ok.get_user(), shared_doc)

        # Specialist doctor locked to CARDIOLOGY cannot log into NEUROLOGY
        form_mismatch = LoginForm(data={'username': 'doc_cardio', 'password': 'Password@123', 'department': 'NEUROLOGY'})
        self.assertFalse(form_mismatch.is_valid())

        # Admin without department succeeds
        form_admin = LoginForm(data={'username': 'admin_test', 'password': 'Password@123', 'department': ''})
        self.assertTrue(form_admin.is_valid())

    def test_dedicated_lab_imaging_and_billing_isolation(self):
        lab_user = User.objects.create_user(username='Lab', password='ngp@25', role='LAB_TECH')
        img_user = User.objects.create_user(username='Imaging', password='ngp@25', role='RADIOLOGIST')
        bill_user = User.objects.create_user(username='Billing', password='ngp@25', role='BILLING')

        for u, allowed_url, denied_urls in (
            (lab_user, reverse('lab_create'), [reverse('invoice_list'), reverse('imaging_list'), reverse('audit_dashboard')]),
            (img_user, reverse('imaging_create'), [reverse('invoice_list'), reverse('lab_dashboard'), reverse('audit_dashboard')]),
            (bill_user, reverse('invoice_create'), [reverse('lab_dashboard'), reverse('imaging_list'), reverse('audit_dashboard')]),
        ):
            TrustedDevice.objects.create(
                user=u, device_fingerprint=self.fp, device_name='Test Browser', status='TRUSTED'
            )
            c = Client(HTTP_USER_AGENT=self.ua)
            c.force_login(u)
            s = c.session
            s['is_mfa_verified'] = True
            s.save()
            self.assertEqual(c.get(allowed_url).status_code, 200)
            for d_url in denied_urls:
                self.assertEqual(c.get(d_url).status_code, 403)

        # Admin has view-only access to Lab, Imaging, and Billing (run views before denied edits)
        TrustedDevice.objects.create(
            user=self.admin, device_fingerprint=self.fp, device_name='Admin Browser', status='TRUSTED'
        )
        admin_client = Client(HTTP_USER_AGENT=self.ua)
        admin_client.force_login(self.admin)
        s = admin_client.session
        s['is_mfa_verified'] = True
        s.save()
        self.assertEqual(admin_client.get(reverse('lab_dashboard')).status_code, 200)
        self.assertEqual(admin_client.get(reverse('imaging_list')).status_code, 200)
        self.assertEqual(admin_client.get(reverse('invoice_list')).status_code, 200)
        self.assertEqual(admin_client.get(reverse('lab_create')).status_code, 403)
        self.assertEqual(admin_client.get(reverse('imaging_create')).status_code, 403)
        self.assertEqual(admin_client.get(reverse('invoice_create')).status_code, 403)

    def test_idle_timeout_logs_out_and_generates_alert(self):
        import time

        TrustedDevice.objects.create(
            user=self.doctor, device_fingerprint=self.fp, device_name='Test Browser', status='TRUSTED'
        )
        c = Client(HTTP_USER_AGENT=self.ua)
        c.force_login(self.doctor)
        s = c.session
        s['is_mfa_verified'] = True
        s['last_activity_at'] = time.time() - 305  # 5 minutes + 5 seconds idle
        s.save()

        resp = c.get(reverse('dashboard'))
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.url, reverse('login'))
        self.assertNotIn('_auth_user_id', c.session)
        self.assertTrue(
            AuditLog.objects.filter(
                actor=self.doctor, action='IDLE_TIMEOUT', outcome='FLAGGED'
            ).exists()
        )

    def test_network_location_and_200_row_dataset_evaluation(self):
        self.assertEqual(classify_network_location('127.0.0.1'), 'Hospital LAN')
        self.assertEqual(classify_network_location('192.168.1.25'), 'Hospital LAN')
        self.assertEqual(classify_network_location('203.0.113.10'), 'External / Outside')

        ext_risk = RiskScoringEngine.evaluate(
            self.doctor, 'VIEW', 'PATIENT', 'EHR_SEGMENT',
            overrides={'hour': 11, 'device_status': 'TRUSTED', 'location': 'External / Outside'},
        )
        self.assertEqual(ext_risk['location'], 'External / Outside')
        self.assertGreater(ext_risk['c_score'], 20.0)

        ev = evaluate_synthetic_dataset()
        self.assertEqual(ev['total_records'], 200)
        self.assertEqual(ev['normal_records'], 120)
        self.assertEqual(ev['suspicious_records'], 80)
        self.assertGreaterEqual(ev['accuracy'], 94.0)
        self.assertGreaterEqual(ev['precision'], 92.0)
        self.assertGreaterEqual(ev['recall'], 93.0)
        self.assertGreaterEqual(ev['f1'], 93.0)
