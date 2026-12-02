from django.conf import settings
from django.db import models


class AuditLog(models.Model):
    OUTCOME_CHOICES = (
        ('ALLOWED', 'Allowed'),
        ('DENIED', 'Denied'),
        ('CHALLENGE', 'Step-Up Challenge'),
        ('FLAGGED', 'Flagged'),
        ('BLOCKED', 'Blocked'),
        ('ERROR', 'Error'),
    )

    RISK_LEVEL_CHOICES = (
        ('LOW', 'Low (0-30)'),
        ('MEDIUM', 'Medium (31-60)'),
        ('HIGH', 'High (61-100)'),
    )

    timestamp = models.DateTimeField(auto_now_add=True)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    location = models.CharField(max_length=40, blank=True, default='')
    action = models.CharField(max_length=255)
    resource = models.CharField(max_length=255)
    segment = models.CharField(max_length=50, blank=True, default='')
    outcome = models.CharField(max_length=20, choices=OUTCOME_CHOICES)
    risk_score = models.FloatField(null=True, blank=True)
    risk_level = models.CharField(max_length=10, choices=RISK_LEVEL_CHOICES, blank=True, default='')
    user_risk = models.FloatField(null=True, blank=True)
    device_risk = models.FloatField(null=True, blank=True)
    context_risk = models.FloatField(null=True, blank=True)
    behavior_risk = models.FloatField(null=True, blank=True)
    device_info = models.CharField(max_length=255, blank=True, default='')
    response_time_ms = models.FloatField(null=True, blank=True)
    details = models.TextField(blank=True, null=True)

    class Meta:
        ordering = ['-timestamp']

    def __str__(self):
        return f"{self.timestamp} - {self.actor} - {self.action} - {self.outcome}"
