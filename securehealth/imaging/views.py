from django.contrib.auth.decorators import login_required
from django.db.models import Q
from django.shortcuts import get_object_or_404, redirect, render
from access_control.policies import PolicyEngine
from audit.models import AuditLog
from audit.signals import get_client_ip
from .forms import ImagingStudyForm
from .models import ImagingStudy


@login_required
def imaging_list(request):
    query = request.GET.get('q', '')
    studies = ImagingStudy.objects.all().select_related('patient', 'ordered_by').order_by('-created_at')
    if request.user.role in ('DOCTOR', 'NURSE') and request.user.department:
        studies = studies.filter(patient__department=request.user.department)
    if query:
        studies = studies.filter(
            Q(body_part__icontains=query)
            | Q(modality__icontains=query)
            | Q(patient__name__icontains=query)
            | Q(findings__icontains=query)
        )
    return render(request, 'imaging/imaging_list.html', {'studies': studies, 'query': query})


@login_required
def imaging_create(request):
    allowed, reason = PolicyEngine.check_access(request.user, 'EDIT', 'IMAGING')
    if not allowed:
        return render(request, '403.html', {'reason': reason}, status=403)

    if request.method == 'POST':
        form = ImagingStudyForm(request.POST)
        if form.is_valid():
            form.save()
            return redirect('imaging_list')
    else:
        form = ImagingStudyForm()
    return render(request, 'imaging/imaging_form.html', {'form': form, 'title': 'Order Imaging Study'})


@login_required
def imaging_update(request, pk):
    study = get_object_or_404(ImagingStudy, pk=pk)
    allowed, reason = PolicyEngine.check_access(request.user, 'EDIT', 'IMAGING', resource_obj=study)
    if not allowed:
        AuditLog.objects.create(
            actor=request.user,
            ip_address=get_client_ip(request),
            action='EDIT',
            resource=f'Imaging:{study.id}',
            segment='IMAGING_SEGMENT',
            outcome='DENIED',
            details=reason,
        )
        return render(request, '403.html', {'reason': reason}, status=403)

    if request.method == 'POST':
        form = ImagingStudyForm(request.POST, instance=study)
        if form.is_valid():
            form.save()
            return redirect('imaging_list')
    else:
        form = ImagingStudyForm(instance=study)
    return render(request, 'imaging/imaging_form.html', {'form': form, 'title': 'Update Imaging Study'})


@login_required
def imaging_delete(request, pk):
    study = get_object_or_404(ImagingStudy, pk=pk)
    allowed, reason = PolicyEngine.check_access(request.user, 'EDIT', 'IMAGING', resource_obj=study)
    if not allowed:
        return render(request, '403.html', {'reason': reason}, status=403)

    if request.method == 'POST':
        study.delete()
        return redirect('imaging_list')
    return render(request, 'imaging/imaging_confirm_delete.html', {'study': study})
