from django.contrib import admin
from .models import LabTest


@admin.register(LabTest)
class LabTestAdmin(admin.ModelAdmin):
    list_display = ('test_name', 'patient', 'requested_by', 'status', 'created_at')
    list_filter = ('status',)
    search_fields = ('test_name', 'patient__name')
