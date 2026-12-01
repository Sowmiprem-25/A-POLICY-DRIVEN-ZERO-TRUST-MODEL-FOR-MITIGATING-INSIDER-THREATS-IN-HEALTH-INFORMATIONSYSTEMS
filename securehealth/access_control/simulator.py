import time
from types import SimpleNamespace
from .policies import PolicyEngine
from .risk_engine import RiskScoringEngine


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


def run_zero_trust_simulations():
    """
    Executes healthcare insider-threat & normal access scenarios (Paper Sec. VI-E)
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
            'overrides': {'hour': 11, 'device_status': 'TRUSTED', 'failed_logins': 0, 'burst_count': 2},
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
            'overrides': {'hour': 14, 'device_status': 'TRUSTED', 'failed_logins': 0, 'burst_count': 1},
        },
        {
            'name': 'Doctor Off-Hours + Unverified Device',
            'category': 'Medium-Risk Context',
            'expected_threat': True,
            'expected_outcome': 'CHALLENGE',
            'user': _mock_user('doc_neuro', 'DOCTOR', 'NEUROLOGY'),
            'action': 'VIEW',
            'resource_type': 'IMAGING',
            'segment': 'IMAGING_SEGMENT',
            'resource_obj': _mock_patient('NEUROLOGY'),
            'overrides': {'hour': 23, 'device_status': 'UNVERIFIED', 'failed_logins': 0, 'burst_count': 3},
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
            'overrides': {'hour': 22, 'device_status': 'UNVERIFIED', 'failed_logins': 0, 'burst_count': 5},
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
            'overrides': {'hour': 2, 'device_status': 'COMPROMISED', 'burst_count': 32, 'alerts_count': 2},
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
            'overrides': {'hour': 3, 'device_status': 'UNVERIFIED', 'failed_logins': 4, 'ip_changed': True},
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
            'overrides': {'hour': 12, 'device_status': 'TRUSTED', 'failed_logins': 0, 'burst_count': 1},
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
            'overrides': {'hour': 12, 'device_status': 'TRUSTED', 'failed_logins': 0, 'burst_count': 1},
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
