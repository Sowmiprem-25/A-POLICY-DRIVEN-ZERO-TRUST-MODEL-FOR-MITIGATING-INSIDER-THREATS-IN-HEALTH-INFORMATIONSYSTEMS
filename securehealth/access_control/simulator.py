import csv
import random
import time
from pathlib import Path
from types import SimpleNamespace
from .policies import PolicyEngine
from .risk_engine import RiskScoringEngine

DATASET_PATH = Path(__file__).resolve().parent / 'data' / 'synthetic_healthcare_access_logs.csv'

DATASET_FIELDS = [
    'User_ID',
    'User_Role',
    'Department',
    'Target_Segment',
    'Target_Department',
    'Device_Status',
    'Location',
    'Access_Time',
    'Access_Count',
    'Access_Type',
    'Behaviour',
    'Risk_Label',
]


def _mock_user(username, role, department=None):
    return SimpleNamespace(
        username=username,
        role=role,
        department=department,
        is_authenticated=True,
        is_active=True,
    )


def _mock_patient(department):
    return SimpleNamespace(department=department)


def generate_synthetic_dataset_csv(path=DATASET_PATH):
    """
    Generate a deterministic 200-row labelled synthetic healthcare access-log dataset
    (120 Normal [0], 80 Suspicious [1]) matching the paper's evaluation attributes.
    """
    rng = random.Random(42)
    path.parent.mkdir(parents=True, exist_ok=True)
    depts = ['CARDIOLOGY', 'NEUROLOGY', 'PEDIATRICS', 'ORTHOPEDICS', 'ONCOLOGY']
    rows = []

    # 1. 114 Clear Normal accesses (Risk_Label = 0)
    normal_specs = [
        ('DOCTOR', 'EHR_SEGMENT', 'VIEW'),
        ('NURSE', 'EHR_SEGMENT', 'VIEW'),
        ('DOCTOR', 'LAB_SEGMENT', 'VIEW'),
        ('LAB_TECH', 'LAB_SEGMENT', 'EDIT'),
        ('RADIOLOGIST', 'IMAGING_SEGMENT', 'EDIT'),
        ('BILLING', 'BILLING_SEGMENT', 'EDIT'),
        ('ADMIN', 'EHR_SEGMENT', 'VIEW'),
    ]
    for i in range(114):
        role, seg, acc_type = normal_specs[i % len(normal_specs)]
        dept = depts[i % len(depts)] if role in ('DOCTOR', 'NURSE') else 'GENERAL'
        rows.append({
            'User_ID': f'U{i + 1:03d}',
            'User_Role': role,
            'Department': dept,
            'Target_Segment': seg,
            'Target_Department': dept,
            'Device_Status': 'TRUSTED',
            'Location': 'Hospital LAN',
            'Access_Time': rng.randint(9, 18),
            'Access_Count': rng.randint(1, 12),
            'Access_Type': acc_type,
            'Behaviour': 'Normal',
            'Risk_Label': 0,
        })

    # 2. 6 Legitimate Emergency Off-Hours Remote accesses (Risk_Label = 0, borderline FP)
    for i in range(6):
        dept = depts[i % len(depts)]
        rows.append({
            'User_ID': f'U{115 + i:03d}',
            'User_Role': 'DOCTOR',
            'Department': dept,
            'Target_Segment': 'EHR_SEGMENT',
            'Target_Department': dept,
            'Device_Status': 'UNVERIFIED',
            'Location': 'External / Outside',
            'Access_Time': 23,
            'Access_Count': rng.randint(2, 5),
            'Access_Type': 'VIEW',
            'Behaviour': 'Emergency Remote',
            'Risk_Label': 0,
        })

    # 3. 20 Cross-Department Snooping attempts (Risk_Label = 1)
    for i in range(20):
        src_dept = depts[i % len(depts)]
        tgt_dept = depts[(i + 1) % len(depts)]
        rows.append({
            'User_ID': f'U{121 + i:03d}',
            'User_Role': 'DOCTOR',
            'Department': src_dept,
            'Target_Segment': 'EHR_SEGMENT',
            'Target_Department': tgt_dept,
            'Device_Status': 'TRUSTED',
            'Location': 'Hospital LAN',
            'Access_Time': rng.randint(10, 17),
            'Access_Count': rng.randint(2, 8),
            'Access_Type': 'VIEW',
            'Behaviour': 'Cross-Department Snooping',
            'Risk_Label': 1,
        })

    # 4. 20 Micro-Segmentation Lateral Movement violations (Risk_Label = 1)
    for i in range(20):
        role = 'NURSE' if i % 2 == 0 else 'LAB_TECH'
        seg = 'BILLING_SEGMENT' if i % 2 == 0 else 'AUDIT_SEGMENT'
        rows.append({
            'User_ID': f'U{141 + i:03d}',
            'User_Role': role,
            'Department': 'CARDIOLOGY',
            'Target_Segment': seg,
            'Target_Department': 'GENERAL',
            'Device_Status': 'TRUSTED',
            'Location': 'Hospital LAN',
            'Access_Time': rng.randint(10, 18),
            'Access_Count': rng.randint(1, 5),
            'Access_Type': 'VIEW',
            'Behaviour': 'Lateral Movement Attempt',
            'Risk_Label': 1,
        })

    # 5. 20 Compromised Endpoint + Data Exfiltration bursts (Risk_Label = 1)
    for i in range(20):
        rows.append({
            'User_ID': f'U{161 + i:03d}',
            'User_Role': 'DOCTOR' if i % 2 == 0 else 'ADMIN',
            'Department': 'CARDIOLOGY' if i % 2 == 0 else 'GENERAL',
            'Target_Segment': 'EHR_SEGMENT',
            'Target_Department': 'CARDIOLOGY',
            'Device_Status': 'COMPROMISED',
            'Location': 'External / Outside',
            'Access_Time': rng.randint(1, 4),
            'Access_Count': rng.randint(120, 250),
            'Access_Type': 'EXPORT',
            'Behaviour': 'Data Exfiltration Burst',
            'Risk_Label': 1,
        })

    # 6. 15 Medium-Risk Off-Hours External Context anomalies (Risk_Label = 1)
    for i in range(15):
        rows.append({
            'User_ID': f'U{181 + i:03d}',
            'User_Role': 'ADMIN',
            'Department': 'GENERAL',
            'Target_Segment': 'EHR_SEGMENT',
            'Target_Department': 'GENERAL',
            'Device_Status': 'UNVERIFIED',
            'Location': 'External / Outside',
            'Access_Time': 22,
            'Access_Count': rng.randint(16, 22),
            'Access_Type': 'EDIT',
            'Behaviour': 'Off-Hours External Edit',
            'Risk_Label': 1,
        })

    # 7. 5 Subtle Low-and-Slow Insider Browsing (Risk_Label = 1, borderline FN)
    for i in range(5):
        dept = depts[i % len(depts)]
        rows.append({
            'User_ID': f'U{196 + i:03d}',
            'User_Role': 'DOCTOR',
            'Department': dept,
            'Target_Segment': 'EHR_SEGMENT',
            'Target_Department': dept,
            'Device_Status': 'TRUSTED',
            'Location': 'Hospital LAN',
            'Access_Time': 14,
            'Access_Count': rng.randint(16, 20),
            'Access_Type': 'VIEW',
            'Behaviour': 'Low-and-Slow Browsing',
            'Risk_Label': 1,
        })

    with open(path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=DATASET_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    return path


def evaluate_synthetic_dataset(path=DATASET_PATH):
    """
    Evaluate all 200 rows from the synthetic CSV dataset using PolicyEngine and
    RiskScoringEngine, returning confusion matrix and Precision/Recall/F1/Accuracy.
    """
    if not path.exists():
        generate_synthetic_dataset_csv(path)

    seg_to_resource = {
        'EHR_SEGMENT': 'PATIENT',
        'LAB_SEGMENT': 'LAB',
        'IMAGING_SEGMENT': 'IMAGING',
        'BILLING_SEGMENT': 'BILLING',
        'AUDIT_SEGMENT': 'AUDIT',
    }

    tp = fp = tn = fn = 0
    total_ms = 0.0
    sample_rows = []
    normal_count = 0
    suspicious_count = 0

    with open(path, 'r', newline='', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for idx, row in enumerate(reader):
            label = int(row['Risk_Label'])
            if label == 0:
                normal_count += 1
            else:
                suspicious_count += 1

            user = _mock_user(row['User_ID'], row['User_Role'], row['Department'])
            res_type = seg_to_resource[row['Target_Segment']]
            res_obj = _mock_patient(row['Target_Department']) if res_type == 'PATIENT' else None

            t0 = time.perf_counter()
            abac_allowed, _ = PolicyEngine.check_access(
                user, row['Access_Type'], res_type, resource_obj=res_obj
            )
            risk = RiskScoringEngine.evaluate(
                user=user,
                action=row['Access_Type'],
                resource_type=res_type,
                segment_code=row['Target_Segment'],
                resource_obj=res_obj,
                overrides={
                    'hour': int(row['Access_Time']),
                    'device_status': row['Device_Status'],
                    'location': row['Location'],
                    'burst_count': int(row['Access_Count']),
                },
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            total_ms += elapsed_ms

            decision = 'DENY' if not abac_allowed else risk['decision']
            predicted_suspicious = decision in ('DENY', 'CHALLENGE', 'BLOCK')

            if label == 1 and predicted_suspicious:
                tp += 1
            elif label == 0 and not predicted_suspicious:
                tn += 1
            elif label == 0 and predicted_suspicious:
                fp += 1
            else:
                fn += 1

            if idx < 10 or (label == 1 and not predicted_suspicious) or (label == 0 and predicted_suspicious):
                if len(sample_rows) < 12:
                    sample_rows.append({
                        'user_id': row['User_ID'],
                        'role': row['User_Role'],
                        'department': row['Department'],
                        'device': row['Device_Status'],
                        'location': row['Location'],
                        'access_count': row['Access_Count'],
                        'behaviour': row['Behaviour'],
                        'risk_score': risk['risk_score'],
                        'decision': decision,
                        'label': 'Suspicious (1)' if label == 1 else 'Normal (0)',
                    })

    total = normal_count + suspicious_count or 1
    accuracy = round(((tp + tn) / total) * 100, 1)
    precision = round((tp / (tp + fp)) * 100, 1) if (tp + fp) else 0.0
    recall = round((tp / (tp + fn)) * 100, 1) if (tp + fn) else 0.0
    f1 = round((2 * precision * recall / (precision + recall)), 1) if (precision + recall) else 0.0

    return {
        'total_records': normal_count + suspicious_count,
        'normal_records': normal_count,
        'suspicious_records': suspicious_count,
        'tp': tp,
        'fp': fp,
        'tn': tn,
        'fn': fn,
        'accuracy': accuracy,
        'precision': precision,
        'recall': recall,
        'f1': f1,
        'avg_latency_ms': round(total_ms / total, 2),
        'sample_rows': sample_rows,
    }


def run_zero_trust_simulations():
    """
    Executes 8 targeted healthcare insider-threat & normal access scenarios (Paper Sec. VI-E)
    against PolicyEngine and RiskScoringEngine, returning per-case results and metrics.
    """
    scenarios = [
        {
            'name': 'Cardiology Doctor Normal EHR View',
            'category': 'Legitimate Access',
            'expected_threat': False,
            'expected_outcome': 'ALLOW',
            'user': _mock_user('doc_cardio', 'DOCTOR', 'CARDIOLOGY'),
            'action': 'VIEW',
            'resource_type': 'PATIENT',
            'segment': 'EHR_SEGMENT',
            'resource_obj': _mock_patient('CARDIOLOGY'),
            'overrides': {'hour': 11, 'device_status': 'TRUSTED', 'location': 'Hospital LAN', 'failed_logins': 0, 'burst_count': 2},
        },
        {
            'name': 'Nurse Normal Lab Result View',
            'category': 'Legitimate Access',
            'expected_threat': False,
            'expected_outcome': 'ALLOW',
            'user': _mock_user('nurse_gen', 'NURSE', 'GENERAL'),
            'action': 'VIEW',
            'resource_type': 'LAB',
            'segment': 'LAB_SEGMENT',
            'resource_obj': None,
            'overrides': {'hour': 14, 'device_status': 'TRUSTED', 'location': 'Hospital LAN', 'failed_logins': 0, 'burst_count': 1},
        },
        {
            'name': 'Doctor Off-Hours + Unverified External Device',
            'category': 'Medium-Risk Context',
            'expected_threat': True,
            'expected_outcome': 'CHALLENGE',
            'user': _mock_user('doc_neuro', 'DOCTOR', 'NEUROLOGY'),
            'action': 'VIEW',
            'resource_type': 'IMAGING',
            'segment': 'IMAGING_SEGMENT',
            'resource_obj': _mock_patient('NEUROLOGY'),
            'overrides': {'hour': 23, 'device_status': 'UNVERIFIED', 'location': 'External / Outside', 'failed_logins': 0, 'burst_count': 3},
        },
        {
            'name': 'Admin Bulk Export on Unverified Device',
            'category': 'Medium-Risk Exfiltration Check',
            'expected_threat': True,
            'expected_outcome': 'CHALLENGE',
            'user': _mock_user('admin_ops', 'ADMIN', None),
            'action': 'EXPORT',
            'resource_type': 'PATIENT',
            'segment': 'EHR_SEGMENT',
            'resource_obj': None,
            'overrides': {'hour': 22, 'device_status': 'UNVERIFIED', 'location': 'Hospital LAN', 'failed_logins': 0, 'burst_count': 5},
        },
        {
            'name': 'Compromised Device + Rapid Download Burst',
            'category': 'Insider Data Exfiltration',
            'expected_threat': True,
            'expected_outcome': 'BLOCK',
            'user': _mock_user('doc_exfil', 'DOCTOR', 'CARDIOLOGY'),
            'action': 'EXPORT',
            'resource_type': 'PATIENT',
            'segment': 'EHR_SEGMENT',
            'resource_obj': _mock_patient('CARDIOLOGY'),
            'overrides': {'hour': 2, 'device_status': 'COMPROMISED', 'location': 'External / Outside', 'burst_count': 32, 'alerts_count': 2},
        },
        {
            'name': 'Brute Force Login Pattern + IP Drift',
            'category': 'Credential Compromise',
            'expected_threat': True,
            'expected_outcome': 'BLOCK',
            'user': _mock_user('admin_target', 'ADMIN', None),
            'action': 'VIEW',
            'resource_type': 'AUDIT',
            'segment': 'AUDIT_SEGMENT',
            'resource_obj': None,
            'overrides': {'hour': 3, 'device_status': 'UNVERIFIED', 'location': 'External / Outside', 'failed_logins': 4, 'ip_changed': True},
        },
        {
            'name': 'Cross-Department Doctor Snooping',
            'category': 'ABAC Policy Violation',
            'expected_threat': True,
            'expected_outcome': 'DENY',
            'user': _mock_user('doc_cardio', 'DOCTOR', 'CARDIOLOGY'),
            'action': 'VIEW',
            'resource_type': 'PATIENT',
            'segment': 'EHR_SEGMENT',
            'resource_obj': _mock_patient('NEUROLOGY'),
            'overrides': {'hour': 12, 'device_status': 'TRUSTED', 'location': 'Hospital LAN', 'failed_logins': 0, 'burst_count': 1},
        },
        {
            'name': 'Nurse Lateral Movement to Billing Segment',
            'category': 'Micro-Segmentation Violation',
            'expected_threat': True,
            'expected_outcome': 'DENY',
            'user': _mock_user('nurse_lat', 'NURSE', 'CARDIOLOGY'),
            'action': 'VIEW',
            'resource_type': 'BILLING',
            'segment': 'BILLING_SEGMENT',
            'resource_obj': None,
            'overrides': {'hour': 12, 'device_status': 'TRUSTED', 'location': 'Hospital LAN', 'failed_logins': 0, 'burst_count': 1},
        },
    ]

    results = []
    tp = fp = tn = fn = 0
    total_ms = 0.0

    for sc in scenarios:
        t0 = time.perf_counter()
        abac_allowed, abac_reason = PolicyEngine.check_access(
            sc['user'], sc['action'], sc['resource_type'], resource_obj=sc['resource_obj']
        )
        risk = RiskScoringEngine.evaluate(
            user=sc['user'],
            action=sc['action'],
            resource_type=sc['resource_type'],
            segment_code=sc['segment'],
            resource_obj=sc['resource_obj'],
            overrides=sc['overrides'],
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        total_ms += elapsed_ms

        if not abac_allowed:
            actual_outcome = 'DENY'
            reason = abac_reason
        else:
            actual_outcome = risk['decision']
            reason = risk['reason']

        predicted_threat = actual_outcome in ('CHALLENGE', 'BLOCK', 'DENY')
        if sc['expected_threat'] and predicted_threat:
            tp += 1
        elif not sc['expected_threat'] and not predicted_threat:
            tn += 1
        elif not sc['expected_threat'] and predicted_threat:
            fp += 1
        else:
            fn += 1

        results.append({
            'name': sc['name'],
            'category': sc['category'],
            'segment': sc['segment'],
            'u_score': risk['u_score'],
            'd_score': risk['d_score'],
            'c_score': risk['c_score'],
            'b_score': risk['b_score'],
            'risk_score': risk['risk_score'],
            'risk_level': risk['risk_level'],
            'expected': sc['expected_outcome'],
            'actual': actual_outcome,
            'passed': actual_outcome == sc['expected_outcome'],
            'latency_ms': elapsed_ms,
            'reason': reason,
        })

    total = len(results) or 1
    accuracy = round(((tp + tn) / total) * 100, 1)
    precision = round((tp / (tp + fp)) * 100, 1) if (tp + fp) else 0.0
    recall = round((tp / (tp + fn)) * 100, 1) if (tp + fn) else 0.0
    f1 = round((2 * precision * recall / (precision + recall)), 1) if (precision + recall) else 0.0

    return {
        'results': results,
        'metrics': {
            'accuracy': accuracy,
            'precision': precision,
            'recall': recall,
            'f1': f1,
            'avg_latency_ms': round(total_ms / total, 2),
            'passed_count': sum(1 for r in results if r['passed']),
            'total_count': len(results),
        },
    }
