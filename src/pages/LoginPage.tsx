import { useEffect, useState } from 'react';
import { useNavigate, Navigate } from 'react-router-dom';
import { Key, Loader2 } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { useAuth } from '@/contexts/AuthContext';
import api from '@/services/api';
import type { AuthFeatures } from '@/types/api';

export function LoginPage() {
    const navigate = useNavigate();
    const { login, completeMfa, isAuthenticated, isLoading: authLoading } = useAuth();

    const [username, setUsername] = useState('');
    const [password, setPassword] = useState('');
    const [error, setError] = useState('');
    const [isLoading, setIsLoading] = useState(false);
    const [challengeId, setChallengeId] = useState<string | null>(null);
    const [mfaCode, setMfaCode] = useState('');
    const [features, setFeatures] = useState<AuthFeatures | null>(null);

    useEffect(() => { api.getAuthFeatures().then(setFeatures).catch(() => setFeatures(null)); }, []);

    // OIDC callback landing (server redirects here): ?oidc=mfa_required
    // means the MFA challenge is in an HttpOnly cookie; ?oidc_error=1 is a
    // generic SSO failure (no detail leaked by design).
    const oidcParam = new URLSearchParams(window.location.search).get('oidc');
    const oidcError = new URLSearchParams(window.location.search).has('oidc_error');
    const [oidcMfa, setOidcMfa] = useState(oidcParam === 'mfa_required');

    if (authLoading) {
        return (
            <div className="flex h-screen items-center justify-center bg-background">
                <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
            </div>
        );
    }

    if (isAuthenticated) {
        return <Navigate to="/" replace />;
    }

    const handleSubmit = async (e: React.FormEvent) => {
        e.preventDefault();
        setError('');
        setIsLoading(true);

        try {
            const result = await login({ username, password });
            if (result.mfaRequired && result.challengeId) {
                setChallengeId(result.challengeId);
            } else if (result.success) {
                navigate(result.mfaEnrollmentRequired ? '/profile?mfa_enrollment_required=1' : '/');
            } else {
                setError(result.error || 'Invalid credentials');
            }
        } catch {
            setError('An error occurred. Please try again.');
        } finally {
            setIsLoading(false);
        }
    };

    return (
        <div className="grid min-h-screen bg-background lg:grid-cols-[minmax(320px,0.9fr)_1fr]">
            <section className="hidden border-r bg-sidebar px-8 py-10 text-sidebar-foreground lg:flex lg:flex-col">
                <div className="flex items-center gap-2">
                    <div className="flex h-8 w-8 items-center justify-center rounded-md bg-primary text-primary-foreground">
                        <Key className="h-4 w-4" />
                    </div>
                    <div>
                        <p className="text-sm font-semibold">Licensing Admin</p>
                        <p className="text-xs text-sidebar-foreground/65">Operations console</p>
                    </div>
                </div>

                <div className="mt-auto max-w-md border-t pt-6">
                    <h1 className="text-2xl font-semibold">Manage licenses with clear operational controls.</h1>
                    <p className="mt-3 text-sm leading-6 text-sidebar-foreground/70">
                        Sign in to issue licenses, review clients, manage products, and maintain administrative access.
                    </p>
                </div>
            </section>

            <main className="flex items-center justify-center px-4 py-10">
                <div className="w-full max-w-sm">
                    <div className="mb-6 border-b pb-4">
                        <div className="mb-4 flex items-center gap-2 lg:hidden">
                            <div className="flex h-8 w-8 items-center justify-center rounded-md bg-primary text-primary-foreground">
                                <Key className="h-4 w-4" />
                            </div>
                            <span className="text-sm font-semibold">Licensing Admin</span>
                        </div>
                        <p className="text-xs font-medium uppercase text-muted-foreground">Access</p>
                        <h1 className="mt-1 text-xl font-semibold">Sign in</h1>
                        <p className="mt-1 text-xs text-muted-foreground">Use your administrator credentials.</p>
                    </div>

                    {oidcError && !oidcMfa && !challengeId && (
                        <div className="mb-4 border-l-2 border-destructive bg-muted px-3 py-2 text-xs text-destructive">
                            SSO sign-in failed. Try again or use your password.
                        </div>
                    )}
                    {oidcMfa ? (
                    <form onSubmit={async (e) => {
                        e.preventDefault(); setError(''); setIsLoading(true);
                        try {
                            const r = await api.completeMfaCookieChallenge(mfaCode.trim());
                            if (r.success) { window.location.href = '/'; return; }
                            setError(r.error || 'Invalid code');
                        } catch { setError('Invalid code'); }
                        setIsLoading(false);
                    }} className="space-y-4">
                        {error && <div className="border-l-2 border-destructive bg-muted px-3 py-2 text-xs text-destructive">{error}</div>}
                        <div className="space-y-1.5">
                            <Label htmlFor="oidc-mfa-code">Authenticator / recovery code</Label>
                            <Input id="oidc-mfa-code" value={mfaCode} onChange={(e) => setMfaCode(e.target.value)}
                                autoComplete="one-time-code" autoFocus required />
                        </div>
                        <Button type="submit" className="w-full" disabled={isLoading}>
                            {isLoading ? 'Verifying…' : 'Verify and sign in'}
                        </Button>
                        <Button type="button" variant="ghost" className="w-full"
                            onClick={() => { setOidcMfa(false); setMfaCode(''); setError(''); }}>
                            Back to password sign-in
                        </Button>
                    </form>
                    ) : challengeId ? (
                    <form onSubmit={async (e) => {
                        e.preventDefault(); setError(''); setIsLoading(true);
                        const r = await completeMfa(challengeId, mfaCode.trim());
                        setIsLoading(false);
                        if (r.success) navigate('/');
                        else setError(r.error || 'Invalid code');
                    }} className="space-y-4">
                        {error && <div className="border-l-2 border-destructive bg-muted px-3 py-2 text-xs text-destructive">{error}</div>}
                        <div className="space-y-1.5">
                            <Label htmlFor="mfa-code">Authenticator / recovery code</Label>
                            <Input id="mfa-code" value={mfaCode} onChange={(e) => setMfaCode(e.target.value)}
                                autoComplete="one-time-code" autoFocus required />
                        </div>
                        <Button type="submit" className="w-full" disabled={isLoading}>
                            {isLoading ? 'Verifying…' : 'Verify and sign in'}
                        </Button>
                        <Button type="button" variant="ghost" className="w-full"
                            onClick={() => { setChallengeId(null); setMfaCode(''); setError(''); }}>
                            Back to password sign-in
                        </Button>
                    </form>
                    ) : (
                    <form onSubmit={handleSubmit} className="space-y-4">
                        {error && (
                            <div className="border-l-2 border-destructive bg-muted px-3 py-2 text-xs text-destructive">
                                {error}
                            </div>
                        )}

                        <div className="space-y-1.5">
                            <Label htmlFor="username">Username</Label>
                            <Input
                                id="username"
                                value={username}
                                onChange={(e) => setUsername(e.target.value)}
                                placeholder="admin"
                                required
                                autoComplete="username"
                                autoFocus
                            />
                        </div>

                        <div className="space-y-1.5">
                            <Label htmlFor="password">Password</Label>
                            <Input
                                id="password"
                                type="password"
                                value={password}
                                onChange={(e) => setPassword(e.target.value)}
                                placeholder="Enter password"
                                required
                                autoComplete="current-password"
                            />
                        </div>

                        <Button type="submit" className="w-full" disabled={isLoading}>
                            {isLoading ? (
                                <>
                                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                                    Signing in...
                                </>
                            ) : (
                                'Sign In'
                            )}
                        </Button>
                    </form>
                    )}
                    {features?.oidc && !challengeId && !oidcMfa && (
                        <div className="mt-4 space-y-2">
                            <div className="flex items-center gap-2 text-xs text-muted-foreground">
                                <span className="h-px flex-1 bg-border" /> or <span className="h-px flex-1 bg-border" />
                            </div>
                            <Button type="button" variant="outline" className="w-full"
                                onClick={() => { window.location.href = api.oidcLoginURL('/'); }}>
                                Sign in with {features.oidc_provider_name || 'SSO'}
                            </Button>
                        </div>
                    )}
                </div>
            </main>
        </div>
    );
}
