from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Count, Q
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from audit.models import AuditLog
from .models import MicroSegmentPolicy, RiskConfiguration, TrustedDevice
from .risk_engine import ensure_default_policies
from .simulator import (
    DATASET_PATH,
    evaluate_synthetic_dataset,
    generate_synthetic_dataset_csv,
    run_zero_trust_simulations,
)


@login_required
def security_center(request):
    """Admin-only Adaptive Risk, Micro-Segmentation, Device Posture & Simulation Center."""
    if not request.session.get('is_mfa_verified', False):
        return redirect('otp_verify')
    if request.user.role != 'ADMIN':
        return render(request, '403.html', {'reason': 'Only Admin can access Security Operations Center'}, status=403)

    config = ensure_default_policies()
    simulation_output = None

    if request.method == 'POST':
        action = request.POST.get('action')
        if action == 'update_device':
            device = get_object_or_404(TrustedDevice, pk=request.POST.get('device_id'))
            new_status = request.POST.get('status')
            if new_status in ('TRUSTED', 'UNVERIFIED', 'COMPROMISED'):
                device.status = new_status
                device.save(update_fields=['status'])
                messages.success(request, f"Device '{device.device_name}' set to {new_status}.")
            return redirect('security_center')

        if action == 'toggle_segment':
            segment = get_object_or_404(MicroSegmentPolicy, pk=request.POST.get('segment_id'))
            segment.is_isolated = not segment.is_isolated
            segment.save(update_fields=['is_isolated'])
            messages.success(
                request,
                f"{segment.name} isolation {'enabled' if segment.is_isolated else 'disabled'}.",
            )
            return redirect('security_center')

        if action == 'update_weights':
            try:
                wu = float(request.POST.get('w_user', config.w_user))
                wd = float(request.POST.get('w_device', config.w_device))
                wc = float(request.POST.get('w_context', config.w_context))
                wb = float(request.POST.get('w_behavior', config.w_behavior))
                if abs((wu + wd + wc + wb) - 1.0) > 0.02:
                    messages.error(request, "Weights w1 + w2 + w3 + w4 must add up to 1.00.")
                else:
                    config.w_user = wu
                    config.w_device = wd
                    config.w_context = wc
                    config.w_behavior = wb
                    config.save()
                    messages.success(request, "Risk scoring weights updated.")
            except ValueError:
                messages.error(request, "Invalid numeric weight entered.")
            return redirect('security_center')

        if action == 'run_simulation':
            simulation_output = run_zero_trust_simulations()

    dataset_eval = evaluate_synthetic_dataset()

    segments = MicroSegmentPolicy.objects.all().order_by('segment_code')
    segment_stats = []
    for seg in segments:
        counts = AuditLog.objects.filter(segment=seg.segment_code).aggregate(
            allowed=Count('id', filter=Q(outcome='ALLOWED')),
            denied=Count('id', filter=Q(outcome='DENIED')),
            challenged=Count('id', filter=Q(outcome='CHALLENGE')),
            blocked=Count('id', filter=Q(outcome='BLOCKED')),
        )
        segment_stats.append({'segment': seg, 'counts': counts})

    devices = TrustedDevice.objects.select_related('user').all()
    risk_summary = AuditLog.objects.aggregate(
        low=Count('id', filter=Q(risk_level='LOW')),
        medium=Count('id', filter=Q(risk_level='MEDIUM')),
        high=Count('id', filter=Q(risk_level='HIGH')),
        alerts=Count('id', filter=Q(action='UEBA_ALERT')),
    )

    return render(request, 'access_control/security_center.html', {
        'config': config,
        'segment_stats': segment_stats,
        'devices': devices,
        'risk_summary': risk_summary,
        'simulation_output': simulation_output,
        'dataset_eval': dataset_eval,
    })


@login_required
def download_dataset_csv(request):
    """Download the 200-row labelled synthetic healthcare access-log CSV."""
    if not request.session.get('is_mfa_verified', False):
        return redirect('otp_verify')
    if request.user.role != 'ADMIN':
        return render(request, '403.html', {'reason': 'Only Admin can download dataset'}, status=403)
    if not DATASET_PATH.exists():
        generate_synthetic_dataset_csv(DATASET_PATH)
    response = HttpResponse(DATASET_PATH.read_text(encoding='utf-8'), content_type='text/csv')
    response['Content-Disposition'] = 'attachment; filename="synthetic_healthcare_access_logs.csv"'
    return response
