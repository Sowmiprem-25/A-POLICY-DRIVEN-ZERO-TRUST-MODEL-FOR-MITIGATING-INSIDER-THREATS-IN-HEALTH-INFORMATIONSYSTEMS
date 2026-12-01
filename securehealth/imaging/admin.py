from django.contrib import admin
from .models import ImagingStudy


@admin.register(ImagingStudy)
class ImagingStudyAdmin(admin.ModelAdmin):
    list_display = ('modality', 'body_part', 'patient', 'ordered_by', 'status', 'created_at')
    list_filter = ('modality', 'status')
    search_fields = ('patient__name', 'body_part', 'findings')
