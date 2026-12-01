from django import forms
from .models import ImagingStudy


class ImagingStudyForm(forms.ModelForm):
    class Meta:
        model = ImagingStudy
        fields = ['patient', 'modality', 'body_part', 'ordered_by', 'status', 'findings']
        widgets = {
            'patient': forms.Select(attrs={'class': 'form-control'}),
            'modality': forms.Select(attrs={'class': 'form-control'}),
            'body_part': forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'e.g., Chest, Brain, Knee'}),
            'ordered_by': forms.Select(attrs={'class': 'form-control'}),
            'status': forms.Select(attrs={'class': 'form-control'}),
            'findings': forms.Textarea(attrs={'class': 'form-control', 'rows': 3}),
        }
