from django.conf import settings
from django.db import models
from patients.models import Patient


class ImagingStudy(models.Model):
    """Represents a medical imaging / radiology study in the isolated IMAGING_SEGMENT."""

    MODALITY_CHOICES = (
        ('XRAY', 'X-Ray'),
        ('MRI', 'MRI'),
        ('CT', 'CT Scan'),
        ('ULTRASOUND', 'Ultrasound'),
    )

    STATUS_CHOICES = (
        ('SCHEDULED', 'Scheduled'),
        ('COMPLETED', 'Completed'),
        ('REVIEWED', 'Reviewed'),
    )

    patient = models.ForeignKey(Patient, on_delete=models.CASCADE, related_name='imaging_studies')
    modality = models.CharField(max_length=20, choices=MODALITY_CHOICES)
    body_part = models.CharField(max_length=100)
    ordered_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        limit_choices_to={'role': 'DOCTOR'},
    )
    findings = models.TextField(blank=True, default='')
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='SCHEDULED')
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.get_modality_display()} ({self.body_part}) - {self.patient.name}"
