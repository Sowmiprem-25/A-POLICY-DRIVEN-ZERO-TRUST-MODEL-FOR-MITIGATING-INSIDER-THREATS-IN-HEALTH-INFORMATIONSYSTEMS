from django.conf import settings
from django.db import models


class TrustedDevice(models.Model):
    """Tracks endpoint devices and their Zero Trust posture per user."""

    STATUS_CHOICES = (
        ('TRUSTED', 'Trusted'),
        ('UNVERIFIED', 'Unverified'),
        ('COMPROMISED', 'Compromised'),
    )

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='devices',
    )
    device_fingerprint = models.CharField(max_length=64)
    device_name = models.CharField(max_length=120, default='Unknown Browser')
    user_agent = models.TextField(blank=True, default='')
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='UNVERIFIED')
    last_seen = models.DateTimeField(auto_now=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = ('user', 'device_fingerprint')
        ordering = ['-last_seen']

    def __str__(self):
        return f"{self.user.username} - {self.device_name} ({self.status})"


class MicroSegmentPolicy(models.Model):
    """Defines isolated healthcare micro-segments and policy thresholds."""

    SENSITIVITY_CHOICES = (
        ('LOW', 'Low'),
        ('MEDIUM', 'Medium'),
        ('HIGH', 'High'),
        ('CRITICAL', 'Critical'),
    )

    segment_code = models.CharField(max_length=40, unique=True)
    name = models.CharField(max_length=100)
    url_prefix = models.CharField(max_length=50)
    sensitivity = models.CharField(max_length=20, choices=SENSITIVITY_CHOICES, default='HIGH')
    allowed_roles = models.CharField(max_length=120, default='ADMIN')
    max_risk_threshold = models.IntegerField(default=60)
    require_trusted_device = models.BooleanField(default=False)
    is_isolated = models.BooleanField(default=True)

    def role_list(self):
        return [r.strip() for r in self.allowed_roles.split(',') if r.strip()]

    def __str__(self):
        return f"{self.name} [{self.segment_code}]"


class RiskConfiguration(models.Model):
    """Stores risk scoring weights (w1..w4 summing to 1.0) and thresholds."""

    w_user = models.FloatField(default=0.25)
    w_device = models.FloatField(default=0.20)
    w_context = models.FloatField(default=0.25)
    w_behavior = models.FloatField(default=0.30)
    low_threshold = models.IntegerField(default=30)
    medium_threshold = models.IntegerField(default=60)

    def __str__(self):
        return (
            f"Weights(U={self.w_user}, D={self.w_device}, "
            f"C={self.w_context}, B={self.w_behavior})"
        )
