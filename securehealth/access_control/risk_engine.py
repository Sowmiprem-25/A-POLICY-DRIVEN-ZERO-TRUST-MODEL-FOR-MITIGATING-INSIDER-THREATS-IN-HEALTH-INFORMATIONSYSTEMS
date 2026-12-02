import hashlib
import ipaddress
from datetime import timedelta
from django.utils import timezone
from audit.models import AuditLog
from audit.signals import get_client_ip
from .models import MicroSegmentPolicy, RiskConfiguration, TrustedDevice


DEFAULT_SEGMENTS = [
    {
        'segment_code': 'EHR_SEGMENT',
        'name': 'Electronic Health Records (EHR)',
        'url_prefix': '/patients/',
        'sensitivity': 'HIGH',
        'allowed_roles': 'ADMIN,DOCTOR,NURSE',
        'max_risk_threshold': 60,
        'require_trusted_device': False,
    },
    {
        'segment_code': 'LAB_SEGMENT',
        'name': 'Laboratory Information System',
        'url_prefix': '/lab/',
        'sensitivity': 'HIGH',
        'allowed_roles': 'ADMIN,DOCTOR,NURSE,LAB_TECH',
        'max_risk_threshold': 60,
        'require_trusted_device': False,
    },
    {
        'segment_code': 'IMAGING_SEGMENT',
        'name': 'Medical Imaging & Radiology',
        'url_prefix': '/imaging/',
        'sensitivity': 'HIGH',
        'allowed_roles': 'ADMIN,DOCTOR,NURSE,RADIOLOGIST',
        'max_risk_threshold': 60,
        'require_trusted_device': False,
    },
    {
        'segment_code': 'BILLING_SEGMENT',
        'name': 'Billing & Financial System',
        'url_prefix': '/billing/',
        'sensitivity': 'CRITICAL',
        'allowed_roles': 'ADMIN,BILLING',
        'max_risk_threshold': 60,
        'require_trusted_device': False,
    },
    {
        'segment_code': 'AUDIT_SEGMENT',
        'name': 'Audit & Security Telemetry',
        'url_prefix': '/audit/',
        'sensitivity': 'CRITICAL',
        'allowed_roles': 'ADMIN',
        'max_risk_threshold': 60,
        'require_trusted_device': False,
    },
]


def ensure_default_policies():
    """Ensure baseline micro-segment policies and risk weights exist in DB."""
    config, _ = RiskConfiguration.objects.get_or_create(id=1)
    required_role_map = {
        'LAB_SEGMENT': 'LAB_TECH',
        'IMAGING_SEGMENT': 'RADIOLOGIST',
        'BILLING_SEGMENT': 'BILLING',
    }
    for seg in DEFAULT_SEGMENTS:
        obj, created = MicroSegmentPolicy.objects.get_or_create(
            segment_code=seg['segment_code'],
            defaults=seg,
        )
        if not created:
            extra_role = required_role_map.get(seg['segment_code'])
            if extra_role and extra_role not in obj.role_list():
                obj.allowed_roles = ','.join(obj.role_list() + [extra_role])
                obj.save(update_fields=['allowed_roles'])
    return config


HOSPITAL_LAN_NETS = (
    ipaddress.ip_network('10.0.0.0/8'),
    ipaddress.ip_network('172.16.0.0/12'),
    ipaddress.ip_network('192.168.0.0/16'),
)


def classify_network_location(ip_str):
    """Classify an IP address as Hospital LAN (loopback/RFC1918) or External / Outside."""
    if not ip_str:
        return 'Hospital LAN'
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        if ip_obj.is_loopback or any(ip_obj in net for net in HOSPITAL_LAN_NETS):
            return 'Hospital LAN'
        return 'External / Outside'
    except ValueError:
        return 'External / Outside'


def extract_device_info(request):
    """Derive a deterministic fingerprint and readable label from the request."""
    if not request:
        return 'sim-device', 'Simulated Workstation', ''
    ua = request.META.get('HTTP_USER_AGENT', 'Unknown')
    lang = request.META.get('HTTP_ACCEPT_LANGUAGE', '')
    raw = f"{ua}|{lang}"
    fingerprint = hashlib.sha256(raw.encode('utf-8')).hexdigest()[:32]

    browser = 'Browser'
    for name in ('Edg', 'Chrome', 'Firefox', 'Safari'):
        if name in ua:
            browser = 'Edge' if name == 'Edg' else name
            break
    os_name = 'Unknown OS'
    for key, label in (
        ('Windows', 'Windows'),
        ('Mac OS', 'macOS'),
        ('Android', 'Android'),
        ('iPhone', 'iOS'),
        ('Linux', 'Linux'),
    ):
        if key in ua:
            os_name = label
            break

    if ua == 'Unknown' or not ua.strip():
        device_name = 'Headless / Automated Client'
    else:
        device_name = f"{browser} on {os_name}"
    return fingerprint, device_name, ua[:500]


def get_or_register_device(user, request, auto_trust=False):
    """Look up or register the user's current device posture record."""
    if not user or not user.is_authenticated:
        return None
    fingerprint, device_name, ua = extract_device_info(request)
    ip = get_client_ip(request) if request else None
    device, created = TrustedDevice.objects.get_or_create(
        user=user,
        device_fingerprint=fingerprint,
        defaults={
            'device_name': device_name,
            'user_agent': ua,
            'ip_address': ip,
            'status': 'TRUSTED' if auto_trust else 'UNVERIFIED',
        },
    )
    if not created:
        changed = False
        if auto_trust and device.status == 'UNVERIFIED':
            device.status = 'TRUSTED'
            changed = True
        if ip and device.ip_address != ip:
            device.ip_address = ip
            changed = True
        if changed:
            device.save()
        else:
            device.save(update_fields=['last_seen'])
    return device


class RiskScoringEngine:
    """
    Implements Adaptive Risk-Aware Zero-Trust scoring from Eq. (1):
        R = w1 * U + w2 * D + w3 * C + w4 * B
    where R in [0, 100]:
        0-30  -> LOW    (ALLOW)
        31-60 -> MEDIUM (CHALLENGE / Step-Up MFA)
        61-100 -> HIGH  (BLOCK)
    """

    OFFICE_START = 8
    OFFICE_END = 20

    @classmethod
    def get_config(cls):
        return ensure_default_policies()

    @classmethod
    def evaluate(
        cls,
        user,
        action,
        resource_type,
        segment_code='',
        device=None,
        request=None,
        resource_obj=None,
        overrides=None,
    ):
        overrides = overrides or {}
        config = cls.get_config()
        now = timezone.localtime(timezone.now())
        hour = overrides.get('hour', now.hour)

        # 1. User Risk (U)
        u_score = 15.0 if getattr(user, 'role', '') == 'ADMIN' else 10.0
        mfa_ok = overrides.get(
            'mfa_verified',
            bool(request.session.get('is_mfa_verified', False)) if request else True,
        )
        if not mfa_ok:
            u_score += 65.0
        if not getattr(user, 'is_active', True):
            u_score += 80.0
        if (
            resource_obj is not None
            and getattr(user, 'role', '') == 'DOCTOR'
            and getattr(user, 'department', None)
            and getattr(resource_obj, 'department', None) != user.department
        ):
            u_score += 45.0
        u_score = min(100.0, max(0.0, u_score))

        # 2. Device Risk (D)
        device_status = overrides.get(
            'device_status',
            device.status if device else 'UNVERIFIED',
        )
        if device_status == 'TRUSTED':
            d_score = 5.0
        elif device_status == 'COMPROMISED':
            d_score = 100.0
        else:
            d_score = 65.0

        ua = request.META.get('HTTP_USER_AGENT', '') if request else 'Mozilla'
        if not ua or any(bot in ua.lower() for bot in ('curl', 'python-requests', 'sqlmap', 'nikto')):
            d_score += 25.0
        d_score = min(100.0, max(0.0, d_score))

        # 3. Context Risk (C)
        c_score = 5.0 if (cls.OFFICE_START <= hour <= cls.OFFICE_END) else 65.0
        if segment_code in ('BILLING_SEGMENT', 'AUDIT_SEGMENT'):
            c_score += 20.0
        elif segment_code == 'IMAGING_SEGMENT':
            c_score += 10.0
        else:
            c_score += 5.0

        if action == 'EXPORT':
            c_score += 25.0
        elif action == 'EDIT':
            c_score += 15.0

        if device_status == 'COMPROMISED':
            c_score += 35.0

        ip_changed = overrides.get('ip_changed', False)
        req_ip = get_client_ip(request) if request else None
        location = overrides.get('location') or classify_network_location(req_ip)
        if location == 'External / Outside':
            c_score += 25.0

        if request and not ip_changed:
            session_ip = request.session.get('session_ip')
            if session_ip and req_ip and session_ip != req_ip:
                ip_changed = True
        if ip_changed:
            c_score += 35.0
        c_score = min(100.0, max(0.0, c_score))

        # 4. Behavior Risk (B)
        if any(k in overrides for k in ('failed_logins', 'denied_count', 'burst_count', 'alerts_count')):
            failed_logins = overrides.get('failed_logins', 0)
            denied_count = overrides.get('denied_count', 0)
            burst_count = overrides.get('burst_count', 0)
            alerts_count = overrides.get('alerts_count', 0)
        else:
            ten_min_ago = timezone.now() - timedelta(minutes=10)
            fifteen_min_ago = timezone.now() - timedelta(minutes=15)
            one_min_ago = timezone.now() - timedelta(seconds=60)
            username = getattr(user, 'username', '')
            failed_logins = AuditLog.objects.filter(
                action='LOGIN_ATTEMPT',
                outcome='DENIED',
                timestamp__gte=ten_min_ago,
                details__icontains=username,
            ).count()
            denied_count = AuditLog.objects.filter(
                actor=user,
                outcome='DENIED',
                timestamp__gte=fifteen_min_ago,
            ).count()
            burst_count = AuditLog.objects.filter(
                actor=user,
                timestamp__gte=one_min_ago,
            ).count()
            alerts_count = AuditLog.objects.filter(
                actor=user,
                action='UEBA_ALERT',
                timestamp__gte=fifteen_min_ago,
            ).count()

        b_score = 0.0
        b_score += min(failed_logins * 25.0, 75.0)
        b_score += min(denied_count * 20.0, 60.0)
        if burst_count >= 25:
            b_score += 80.0
        elif burst_count >= 15:
            b_score += 35.0
        b_score += min(alerts_count * 15.0, 40.0)
        b_score = min(100.0, max(0.0, b_score))

        # Equation (1): R = w1*U + w2*D + w3*C + w4*B
        total_weight = (config.w_user + config.w_device + config.w_context + config.w_behavior) or 1.0
        risk_score = (
            config.w_user * u_score
            + config.w_device * d_score
            + config.w_context * c_score
            + config.w_behavior * b_score
        ) / total_weight
        risk_score = round(min(100.0, max(0.0, risk_score)), 2)

        if risk_score <= config.low_threshold:
            risk_level = 'LOW'
            decision = 'ALLOW'
        elif risk_score <= config.medium_threshold:
            risk_level = 'MEDIUM'
            decision = 'CHALLENGE'
        else:
            risk_level = 'HIGH'
            decision = 'BLOCK'

        reasons = []
        if d_score >= 50:
            reasons.append(f"Device posture={device_status}")
        if location == 'External / Outside':
            reasons.append("External / Outside network location")
        if c_score >= 50:
            reasons.append("High-sensitivity or off-hours/IP-drift context")
        if b_score >= 25:
            reasons.append("Anomalous user behavior / burst or violation history")
        if not reasons:
            reasons.append("Normal risk profile")

        return {
            'risk_score': risk_score,
            'risk_level': risk_level,
            'decision': decision,
            'location': location,
            'u_score': round(u_score, 1),
            'd_score': round(d_score, 1),
            'c_score': round(c_score, 1),
            'b_score': round(b_score, 1),
            'reason': '; '.join(reasons),
        }
