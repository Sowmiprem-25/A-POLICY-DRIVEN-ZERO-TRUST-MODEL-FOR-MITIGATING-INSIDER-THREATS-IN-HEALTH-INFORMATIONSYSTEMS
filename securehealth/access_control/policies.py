from accounts.models import User

class PolicyEngine:
    @staticmethod
    def check_access(user, action, resource_type, resource_obj=None):
        """
        Central ABAC Logic.
        Returns (Allowed: bool, Reason: str)
        """
        
        # 1. Deny if not MFA verified (except for specific whitelist like login/otp/static)
        # Note: This check is usually handled in middleware before calling this, 
        # but good to have as a fallback logic rule.
        
        # 2. Admin super-access
        if user.role == 'ADMIN':
            return True, "Admin access granted"

        # 3. Policy: Billing Access
        if resource_type == 'BILLING':
            # Only Admin allows billing (Policy 9 of requirements)
            if user.role == 'ADMIN':
                 return True, "Admin billing access"
            return False, f"Role {user.role} denied billing access"

        # 4. Policy: Lab Access
        if resource_type == 'LAB':
            # NEW RULE: Only Admin can Add/Edit/Delete
            if action == 'EDIT' and user.role != 'ADMIN':
                return False, "Only Admin can manage lab records"

            # Doctor & Nurse can view
            # Admin full access
            if user.role in ['DOCTOR', 'NURSE', 'ADMIN']:
                return True, "Medical staff lab access granted"
            return False, "Unauthorized for lab"

        # 5. Policy: Patient Records
        if resource_type == 'PATIENT':
            # NEW RULE: Only Admin can Add/Edit/Delete
            if action == 'EDIT' and user.role != 'ADMIN':
                return False, "Only Admin can edit patient records"

            if user.role == 'DOCTOR':
                # Doctor can only see their department (unless they are a General/All doctor i.e. dept is None)
                if user.department and resource_obj and resource_obj.department != user.department:
                     return False, "Doctor denied: Wrong Department"
                return True, "Doctor patient access granted"
            
            if user.role == 'NURSE':
                # Nurse Read-Only (Action check)
                if action != 'VIEW':
                    return False, "Nurse denied: Read-Only access"
                return True, "Nurse patient view granted"

        # Default Deny
        return False, "Implicit Deny"
