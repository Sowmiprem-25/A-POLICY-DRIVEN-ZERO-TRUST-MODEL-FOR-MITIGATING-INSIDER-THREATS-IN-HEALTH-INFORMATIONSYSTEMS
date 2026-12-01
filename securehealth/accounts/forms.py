from django import forms
from django.contrib.auth.forms import AuthenticationForm, PasswordChangeForm
from .models import User

class LoginForm(AuthenticationForm):
    username = forms.CharField(widget=forms.TextInput(attrs={
        'class': 'form-control',
        'placeholder': 'Username',
        'autocomplete': 'off',
        'readonly': 'readonly',
        'onfocus': "this.removeAttribute('readonly');",
        'autofocus': True
    }))
    password = forms.CharField(widget=forms.PasswordInput(attrs={
        'class': 'form-control',
        'placeholder': 'Password',
        'autocomplete': 'new-password',
        'readonly': 'readonly',
        'onfocus': "this.removeAttribute('readonly');",
    }))
    department = forms.ChoiceField(
        choices=[('', '-- Select Department (Doctor / Nurse) --')] + list(User.DEPARTMENT_CHOICES),
        required=False,
        widget=forms.Select(attrs={'class': 'form-control'}),
        label='Department',
    )

    def clean(self):
        cleaned_data = super().clean()
        user = self.get_user()
        dept = cleaned_data.get('department')
        if user and user.role in ('DOCTOR', 'NURSE'):
            if user.username.upper() in ('DOCTOR', 'NURSE'):
                if not dept:
                    raise forms.ValidationError(
                        "Please select a Department to log in as Doctor or Nurse."
                    )
            elif user.department and dept and dept != user.department:
                raise forms.ValidationError(
                    f"Department mismatch: this account belongs to {user.get_department_display()}."
                )
            elif not user.department and not dept:
                raise forms.ValidationError(
                    "Please select a Department to log in."
                )
        return cleaned_data

class OTPForm(forms.Form):
    otp_token = forms.CharField(widget=forms.TextInput(attrs={
        'class': 'form-control',
        'placeholder': 'Enter 6-digit OTP',
        'autocomplete': 'off',
        'pattern': '[0-9]*', 
        'inputmode': 'numeric'
    }), max_length=6, min_length=6, label="OTP Verification")


class ProfileSettingsForm(forms.ModelForm):
    """Form for updating a user's username, email/Gmail, avatar, and UI theme."""
    class Meta:
        model = User
        fields = ['username', 'email', 'avatar', 'theme']
        labels = {
            'email': 'Gmail / Email Address',
            'avatar': 'Profile Avatar',
            'theme': 'Theme Preference',
        }
        widgets = {
            'username': forms.TextInput(attrs={'class': 'form-control'}),
            'email': forms.EmailInput(attrs={'class': 'form-control', 'placeholder': 'user@gmail.com'}),
            'avatar': forms.Select(attrs={'class': 'form-control'}),
            'theme': forms.Select(attrs={'class': 'form-control'}),
        }


class CustomPasswordChangeForm(PasswordChangeForm):
    """Styled password change form preserving the active session."""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field in self.fields.values():
            field.widget.attrs['class'] = 'form-control'
            field.widget.attrs['autocomplete'] = 'new-password'
            field.widget.attrs['readonly'] = 'readonly'
            field.widget.attrs['onfocus'] = "this.removeAttribute('readonly');"
