import hmac
from io import BytesIO
import secrets
import time
from django.conf import settings
from django.core.mail import send_mail
from django.http import JsonResponse
from django.shortcuts import render, redirect
from django.contrib.auth import authenticate, login, logout, update_session_auth_hash
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from .forms import LoginForm, OTPForm, ProfileSettingsForm, CustomPasswordChangeForm
from .models import User
from audit.models import AuditLog
from audit.signals import get_client_ip
from audit.ueba import UEBAEngine
from access_control.risk_engine import get_or_register_device


def _build_qr_svg(uri):
    """Return an inline SVG QR code for the TOTP URI, or None if qrcode is not installed."""
    try:
        import qrcode
        from qrcode.image.svg import SvgPathImage
    except ImportError:
        return None
    img = qrcode.make(uri, image_factory=SvgPathImage)
    buf = BytesIO()
    img.save(buf)
    return buf.getvalue().decode('utf-8')


def _clear_email_otp(request):
    for key in ('email_otp_user_id', 'email_otp_code', 'email_otp_expires_at'):
        request.session.pop(key, None)


def _send_email_otp(request, user):
    """Generate a single-use 6-digit OTP and send it to the user's registered email."""
    if not user.email:
        return False, "No email address is registered for this account."

    otp_code = f"{secrets.randbelow(1_000_000):06d}"
    request.session['email_otp_user_id'] = user.id
    request.session['email_otp_code'] = otp_code
    request.session['email_otp_expires_at'] = time.time() + 300

    try:
        send_mail(
            subject="SecureHealth Login Verification Code",
            message=(
                f"Hello {user.username},\n\n"
                f"Your SecureHealth one-time verification code is: {otp_code}\n"
                f"This code is valid for 5 minutes.\n"
            ),
            from_email=settings.DEFAULT_FROM_EMAIL,
            recipient_list=[user.email],
            fail_silently=False,
        )
    except Exception as exc:
        _clear_email_otp(request)
        return False, f"Could not send OTP email: {exc}"

    if settings.EMAIL_BACKEND == 'django.core.mail.backends.console.EmailBackend':
        return True, (
            f"SMTP is not configured in .env yet — check your runserver terminal "
            f"for the 6-digit OTP generated for {user.email}."
        )

    return True, f"A 6-digit verification code has been sent to {user.email}."


def _verify_email_otp(request, user, token):
    """Verify and consume the session-stored email OTP if valid and unexpired."""
    session_user_id = request.session.get('email_otp_user_id')
    expected_code = request.session.get('email_otp_code')
    expires_at = request.session.get('email_otp_expires_at', 0)

    if session_user_id != user.id or not expected_code:
        return False
    if time.time() > expires_at:
        _clear_email_otp(request)
        return False
    if hmac.compare_digest(token, expected_code):
        _clear_email_otp(request)
        return True
    return False

def login_view(request):
    if request.user.is_authenticated:
        return redirect('dashboard')
        
    if request.method == 'POST':
        form = LoginForm(request, data=request.POST)
        if form.is_valid():
            user = form.get_user()
            selected_dept = form.cleaned_data.get('department')
            if user.role in ('DOCTOR', 'NURSE') and selected_dept:
                if user.username.upper() in ('DOCTOR', 'NURSE') or not user.department:
                    user.department = selected_dept
                    user.save(update_fields=['department'])
                request.session['active_department'] = selected_dept
            # Store user ID in session for OTP step, but don't login yet
            request.session['pre_mfa_user_id'] = user.id
            return redirect('otp_verify')
    else:
        form = LoginForm()
    
    return render(request, 'accounts/login.html', {'form': form})

def otp_verify_view(request):
    is_step_up = bool(request.user.is_authenticated and request.session.get('step_up_required'))
    if is_step_up:
        user = request.user
    else:
        user_id = request.session.get('pre_mfa_user_id')
        if not user_id:
            return redirect('login')
        try:
            user = User.objects.get(id=user_id)
        except User.DoesNotExist:
            return redirect('login')

    secret = user.generate_totp_secret()

    if request.method == 'POST':
        if request.POST.get('action') == 'send_email_otp':
            sent, msg = _send_email_otp(request, user)
            if sent:
                messages.success(request, msg)
            else:
                messages.error(request, msg)
            return redirect('otp_verify')

        form = OTPForm(request.POST)
        if form.is_valid():
            token = form.cleaned_data['otp_token']
            totp_ok = user.verify_totp(token)
            email_ok = (not totp_ok) and _verify_email_otp(request, user, token)

            if totp_ok or email_ok:
                if totp_ok and not user.mfa_enrolled:
                    user.mfa_enrolled = True
                    user.save(update_fields=['mfa_enrolled'])

                _clear_email_otp(request)

                if is_step_up:
                    request.session['step_up_verified_until'] = time.time() + 300
                    request.session['session_ip'] = get_client_ip(request)
                    request.session.pop('step_up_required', None)
                    request.session.pop('step_up_reason', None)
                    next_url = request.session.pop('step_up_next', None) or 'dashboard'
                    AuditLog.objects.create(
                        actor=user,
                        ip_address=get_client_ip(request),
                        action="STEP_UP_MFA",
                        resource="Identity",
                        segment="IDENTITY",
                        outcome="ALLOWED",
                        details="Step-up MFA verification succeeded",
                    )
                    messages.success(request, "Step-up verification complete. Elevated trust granted for 5 minutes.")
                    return redirect(next_url)

                # Initial login MFA success
                login(request, user)
                is_suspicious, alerts, action = UEBAEngine.analyze_login(user, request)

                if action == 'BLOCK':
                    logout(request)
                    messages.error(request, "Security Lockdown: Suspicious login pattern detected. Access Denied.")
                    return redirect('login')

                get_or_register_device(user, request, auto_trust=True)
                request.session['is_mfa_verified'] = True
                request.session['session_ip'] = get_client_ip(request)
                request.session['last_activity_at'] = time.time()
                request.session.pop('pre_mfa_user_id', None)
                return redirect('dashboard')
            else:
                form.add_error('otp_token', 'Invalid or expired OTP Code')
    else:
        form = OTPForm()

    show_setup = not user.mfa_enrolled
    qr_svg = _build_qr_svg(user.get_totp_uri()) if show_setup else None

    return render(request, 'accounts/otp.html', {
        'form': form,
        'show_setup': show_setup,
        'totp_secret': secret if show_setup else None,
        'qr_svg': qr_svg,
        'user_email': user.email,
        'is_step_up': is_step_up,
        'step_up_reason': request.session.get('step_up_reason', ''),
    })

@login_required
def dashboard_view(request):
    if not request.session.get('is_mfa_verified', False):
        return redirect('otp_verify')

    # Clear abandoned step-up prompt flags if the user returns to dashboard
    request.session.pop('step_up_required', None)
    request.session.pop('step_up_next', None)
    request.session.pop('step_up_reason', None)
        
    return render(request, 'accounts/dashboard.html', {
        'role': request.user.get_role_display(),
        'department': request.user.get_department_display() or "All Departments"
    })


@login_required
def profile_settings_view(request):
    """Allow an authenticated user to update profile details, theme, avatar, or password."""
    if not request.session.get('is_mfa_verified', False):
        return redirect('otp_verify')

    profile_form = ProfileSettingsForm(instance=request.user)
    password_form = CustomPasswordChangeForm(request.user)

    if request.method == 'POST':
        form_type = request.POST.get('form_type')
        if form_type == 'profile':
            profile_form = ProfileSettingsForm(request.POST, instance=request.user)
            if profile_form.is_valid():
                profile_form.save()
                AuditLog.objects.create(
                    actor=request.user,
                    ip_address=get_client_ip(request),
                    action="PROFILE_UPDATE",
                    resource="AccountSettings",
                    outcome="ALLOWED",
                    details=f"Updated profile settings (theme={request.user.theme}, avatar={request.user.avatar})",
                )
                messages.success(request, "Profile & theme settings updated.")
                return redirect('profile_settings')
        elif form_type == 'password':
            password_form = CustomPasswordChangeForm(request.user, request.POST)
            if password_form.is_valid():
                user = password_form.save()
                update_session_auth_hash(request, user)
                AuditLog.objects.create(
                    actor=request.user,
                    ip_address=get_client_ip(request),
                    action="PASSWORD_CHANGE",
                    resource="AccountSettings",
                    outcome="ALLOWED",
                    details="User changed account password",
                )
                messages.success(request, "Password changed successfully.")
                return redirect('profile_settings')

    return render(request, 'accounts/profile.html', {
        'profile_form': profile_form,
        'password_form': password_form,
    })


@login_required
def set_theme_view(request):
    """Persist the user's selected UI theme (light, glass, dark)."""
    if request.method != 'POST':
        return JsonResponse({'ok': False, 'error': 'POST required'}, status=405)
    theme = request.POST.get('theme', '')
    if theme not in ('light', 'glass', 'dark'):
        return JsonResponse({'ok': False, 'error': 'Invalid theme'}, status=400)
    request.user.theme = theme
    request.user.save(update_fields=['theme'])
    return JsonResponse({'ok': True, 'theme': theme})


def logout_view(request):
    reason = request.GET.get('reason', '')
    if reason == 'idle' and request.user.is_authenticated:
        AuditLog.objects.create(
            actor=request.user,
            ip_address=get_client_ip(request),
            action="IDLE_TIMEOUT",
            resource="Session",
            segment="IDENTITY",
            outcome="FLAGGED",
            risk_score=40.0,
            risk_level="MEDIUM",
            details="User automatically logged out after 5 minutes of inactivity.",
        )
    logout(request)
    if reason == 'idle':
        messages.warning(
            request,
            "Security Alert: You were automatically logged out after 5 minutes of inactivity.",
        )
    return redirect('login')
