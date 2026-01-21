from django import forms
from django.contrib.auth.forms import AuthenticationForm

class LoginForm(AuthenticationForm):
    username = forms.CharField(widget=forms.TextInput(attrs={
        'class': 'form-control',
        'placeholder': 'Username',
        'autofocus': True
    }))
    password = forms.CharField(widget=forms.PasswordInput(attrs={
        'class': 'form-control',
        'placeholder': 'Password'
    }))

class OTPForm(forms.Form):
    otp_token = forms.CharField(widget=forms.TextInput(attrs={
        'class': 'form-control',
        'placeholder': 'Enter 6-digit OTP',
        'autocomplete': 'off',
        'pattern': '[0-9]*', 
        'inputmode': 'numeric'
    }), max_length=6, min_length=6, label="OTP Verification")
