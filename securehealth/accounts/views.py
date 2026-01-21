from django.shortcuts import render, redirect
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from .forms import LoginForm, OTPForm
from .models import User
from audit.ueba import UEBAEngine

def login_view(request):
    if request.user.is_authenticated:
        return redirect('dashboard')
        
    if request.method == 'POST':
        form = LoginForm(request, data=request.POST)
        if form.is_valid():
            user = form.get_user()
            # Store user ID in session for OTP step, but don't login yet
            request.session['pre_mfa_user_id'] = user.id
            return redirect('otp_verify')
    else:
        form = LoginForm()
    
    return render(request, 'accounts/login.html', {'form': form})

def otp_verify_view(request):
    user_id = request.session.get('pre_mfa_user_id')
    if not user_id:
        return redirect('login')
        
    try:
        user = User.objects.get(id=user_id)
    except User.DoesNotExist:
        return redirect('login')

    if request.method == 'POST':
        form = OTPForm(request.POST)
        if form.is_valid():
            token = form.cleaned_data['otp_token']
            if user.verify_totp(token):
                # Success
                login(request, user)
                
                # UEBA: Run behavior analysis on this login
                is_suspicious, alerts, action = UEBAEngine.analyze_login(user, request)

                if action == 'BLOCK':
                    logout(request)
                    messages.error(request, "Security Lockdown: Suspicious login pattern detected. Access Denied.")
                    return redirect('login')

                request.session['is_mfa_verified'] = True
                del request.session['pre_mfa_user_id']
                return redirect('dashboard')
            else:
                form.add_error('otp_token', 'Invalid OTP Code')
    else:
        form = OTPForm()
        
        # FOR DEMO/DEBUG PURPOSES ONLY: Print the secret if needed to set up authenticator
        if not user.totp_secret:
             secret = user.generate_totp_secret()
             print(f"DEBUG: Generated Secret for {user.username}: {secret}")
             # In a real app, you'd show a QR code here if it was first time setup
             
    return render(request, 'accounts/otp.html', {'form': form})

@login_required
def dashboard_view(request):
    if not request.session.get('is_mfa_verified', False):
        return redirect('otp_verify')
        
    return render(request, 'accounts/dashboard.html', {
        'role': request.user.get_role_display(),
        'department': request.user.get_department_display() or "All Departments"
    })

def logout_view(request):
    logout(request)
    return redirect('login')
