import type { ReactNode } from 'react';
import { Navigate } from 'react-router-dom';
import { useAuth } from '@/contexts/AuthContext';

/** UI gate only — the server enforces RBAC on every API call. Users whose
 * session carries no/unknown role get least privilege (no admin routes). */
export function RequireRole({ roles, children }: { roles: string[]; children: ReactNode }) {
    const { hasRole, isLoading } = useAuth();
    if (isLoading) return null;
    if (!hasRole(...roles)) return <Navigate to="/dashboard" replace />;
    return <>{children}</>;
}
