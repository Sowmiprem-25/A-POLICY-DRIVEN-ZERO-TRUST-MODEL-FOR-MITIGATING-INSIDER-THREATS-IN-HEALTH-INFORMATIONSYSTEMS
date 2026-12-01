from django.contrib import admin
from .models import Patient


@admin.register(Patient)
class PatientAdmin(admin.ModelAdmin):
    list_display = ('name', 'age', 'gender', 'phone_number', 'department', 'diagnosis')
    list_filter = ('department', 'gender')
    search_fields = ('name', 'phone_number', 'diagnosis')
