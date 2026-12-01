from .models import MicroSegmentPolicy


class PolicyEngine:
    @staticmethod
    def check_access(user, action, resource_type, resource_obj=None):
        """
        Central ABAC + Micro-Segmentation Policy Decision Point (PDP).
        Returns (Allowed: bool, Reason: str)
        """
        if not user or not user.is_authenticated:
            return False, "Unauthenticated user denied"

        segment_map = {
            'PATIENT': 'EHR_SEGMENT',
            'LAB': 'LAB_SEGMENT',
            'IMAGING': 'IMAGING_SEGMENT',
            'BILLING': 'BILLING_SEGMENT',
            'AUDIT': 'AUDIT_SEGMENT',
        }
        seg_code = segment_map.get(resource_type)
        if seg_code:
            seg = MicroSegmentPolicy.objects.filter(segment_code=seg_code).first()
            if seg and seg.is_isolated and user.role not in seg.role_list():
                return False, f"Micro-segmentation policy ({seg.name}) denies role {user.role}"

        # Policy: Billing Access (Billing Officer full access; Admin read-only)
        if resource_type == 'BILLING':
            if user.role == 'BILLING':
                return True, "Billing Officer billing access granted"
            if user.role == 'ADMIN':
                if action != 'VIEW':
                    return False, "Admin has view-only access to billing; use Billing login to edit"
                return True, "Admin billing view granted"
            return False, f"Role {user.role} denied billing access"

        # Policy: Lab Access (Lab Tech full access; Admin/Doctor/Nurse view-only)
        if resource_type == 'LAB':
            if user.role == 'LAB_TECH':
                return True, "Lab Technician full lab access granted"
            if action == 'EDIT':
                return False, "Only Lab Technician login can manage lab records"
            if action == 'EXPORT' and user.role == 'NURSE':
                return False, "Nurse denied: Bulk export restricted"
            if user.role in ['ADMIN', 'DOCTOR', 'NURSE']:
                if (
                    user.role == 'DOCTOR'
                    and user.department
                    and resource_obj is not None
                    and getattr(resource_obj, 'patient', None)
                    and resource_obj.patient.department != user.department
                ):
                    return False, "Doctor denied: Lab test belongs to another department"
                return True, "Lab view access granted"
            return False, "Unauthorized for lab"

        # Policy: Medical Imaging Access (Radiologist full access; Admin/Doctor/Nurse view-only)
        if resource_type == 'IMAGING':
            if user.role == 'RADIOLOGIST':
                return True, "Radiologist full imaging access granted"
            if action == 'EDIT':
                return False, "Only Radiologist login can manage imaging studies"
            if action == 'EXPORT' and user.role == 'NURSE':
                return False, "Nurse denied: Imaging export restricted"
            if user.role in ['ADMIN', 'DOCTOR', 'NURSE']:
                if (
                    user.role == 'DOCTOR'
                    and user.department
                    and resource_obj is not None
                    and getattr(resource_obj, 'patient', None)
                    and resource_obj.patient.department != user.department
                ):
                    return False, "Doctor denied: Imaging study belongs to another department"
                return True, "Imaging view access granted"
            return False, "Unauthorized for imaging"

        # Admin super-access for EHR Patients & Audit Logs
        if user.role == 'ADMIN':
            return True, "Admin access granted"

        # Policy: Audit Access (Admin only)
        if resource_type == 'AUDIT':
            return False, f"Role {user.role} denied audit log access"

        # Policy: Patient / EHR Records
        if resource_type == 'PATIENT':
            if action == 'EDIT' and user.role != 'ADMIN':
                return False, "Only Admin can edit patient records"
            if action == 'EXPORT' and user.role == 'NURSE':
                return False, "Nurse denied: Bulk EHR export restricted"

            if user.role == 'DOCTOR':
                if user.department and resource_obj and resource_obj.department != user.department:
                    return False, "Doctor denied: Wrong Department"
                return True, "Doctor patient access granted"

            if user.role == 'NURSE':
                if action != 'VIEW':
                    return False, "Nurse denied: Read-Only access"
                if user.department and resource_obj and resource_obj.department != user.department:
                    return False, "Nurse denied: Wrong Department"
                return True, "Nurse patient view granted"

        return False, "Implicit Deny"
