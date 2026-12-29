import { useEffect, useState } from 'react';
import { ShieldCheck, ShieldOff } from 'lucide-react';
import api from '@/services/api';
import type { AuthFeatures, MfaEnrollment, MfaStatus } from '@/types/api';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import { useToast } from '@/hooks/use-toast';

/**
 * TOTP MFA enrollment / recovery codes / disable. Feature-detected:
 * renders nothing when the server has no MFA endpoints (v0.2.0 servers).
 * API contract: docs/AUTH_API_CONTRACT.md.
 */
export function MfaPanel() {
    const { toast } = useToast();
    const [features, setFeatures] = useState<AuthFeatures | null>(null);
    const [status, setStatus] = useState<MfaStatus | null>(null);
    const [password, setPassword] = useState('');
    const [code, setCode] = useState('');
    const [enrollment, setEnrollment] = useState<MfaEnrollment | null>(null);
    const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
    const [busy, setBusy] = useState(false);

    const refresh = async () => {
        const r = await api.getMfaStatus();
        if (r.success && r.data) setStatus(r.data);
    };

    useEffect(() => {
        let live = true;
        api.getAuthFeatures().then((f) => {
            if (!live) return;
            setFeatures(f);
            if (f.mfa_totp) void refresh();
        });
        return () => { live = false; };
    }, []);

    if (!features?.mfa_totp) return null;

    const run = async (fn: () => Promise<{ success: boolean; error?: string }>, ok: string) => {
        setBusy(true);
        const r = await fn();
        setBusy(false);
        if (r.success) { toast({ title: ok }); setPassword(''); setCode(''); await refresh(); }
        else toast({ title: 'Failed', description: r.error, variant: 'destructive' });
        return r;
    };

    return (
        <Card className="rounded-md border">
            <CardHeader>
                <CardTitle className="flex items-center gap-2 text-lg">
                    {status?.enabled ? <ShieldCheck className="h-5 w-5 text-primary" /> : <ShieldOff className="h-5 w-5 text-muted-foreground" />}
                    Two-factor authentication (TOTP)
                    <Badge variant={status?.enabled ? 'secondary' : 'outline'}>
                        {status?.enabled ? 'Enrolled' : 'Not enrolled'}
                    </Badge>
                </CardTitle>
                <CardDescription>
                    {status?.enabled
                        ? `Recovery codes remaining: ${status.recovery_codes_unused ?? '—'}`
                        : 'Add an authenticator app as a second factor for sign-in and sensitive actions.'}
                </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
                {recoveryCodes && (
                    <div className="space-y-2 border bg-muted p-3">
                        <p className="text-xs font-medium">Save these recovery codes now — shown once. Each works once.</p>
                        <pre className="text-xs leading-5">{recoveryCodes.join('\n')}</pre>
                        <Button size="sm" variant="outline" onClick={() => setRecoveryCodes(null)}>I saved them</Button>
                    </div>
                )}
                {!status?.enabled && !enrollment && (
                    <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); void run(async () => {
                        const r = await api.enrollMfa(password);
                        if (r.success && r.data) setEnrollment(r.data);
                        return r;
                    }, 'Scan the secret, then confirm with a code'); }}>
                        <div className="space-y-1.5">
                            <Label htmlFor="mfa-password">Current password</Label>
                            <Input id="mfa-password" type="password" value={password} autoComplete="current-password"
                                onChange={(e) => setPassword(e.target.value)} required />
                        </div>
                        <Button type="submit" disabled={busy}>Start enrollment</Button>
                    </form>
                )}
                {enrollment && (
                    <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); void run(async () => {
                        const r = await api.confirmMfaEnrollment('', code.trim());
                        if (r.success && r.data) { setRecoveryCodes(r.data.recovery_codes); setEnrollment(null); }
                        return r;
                    }, 'MFA enrolled'); }}>
                        <p className="text-xs text-muted-foreground">
                            Add this secret to your authenticator app (or open the otpauth link on the device):
                        </p>
                        <pre className="break-all border bg-muted p-3 text-xs">{enrollment.secret}</pre>
                        <a className="text-xs underline" href={enrollment.otpauth_uri}>Open in authenticator app</a>
                        <div className="space-y-1.5">
                            <Label htmlFor="mfa-code">6-digit code</Label>
                            <Input id="mfa-code" value={code} onChange={(e) => setCode(e.target.value)}
                                autoComplete="one-time-code" inputMode="numeric" required />
                        </div>
                        <Button type="submit" disabled={busy}>Confirm enrollment</Button>
                    </form>
                )}
                {status?.enabled && (
                    <form className="space-y-3" onSubmit={(e) => e.preventDefault()}>
                        <div className="grid gap-3 sm:grid-cols-2">
                            <div className="space-y-1.5">
                                <Label htmlFor="mfa-password2">Current password</Label>
                                <Input id="mfa-password2" type="password" value={password} autoComplete="current-password"
                                    onChange={(e) => setPassword(e.target.value)} />
                            </div>
                            <div className="space-y-1.5">
                                <Label htmlFor="mfa-code2">Authenticator / recovery code</Label>
                                <Input id="mfa-code2" value={code} onChange={(e) => setCode(e.target.value)}
                                    autoComplete="one-time-code" />
                            </div>
                        </div>
                        <div className="flex gap-2">
                            <Button variant="outline" disabled={busy || !password || !code} onClick={() => void run(async () => {
                                const r = await api.regenerateRecoveryCodes(password, code.trim());
                                if (r.success && r.data) setRecoveryCodes(r.data.recovery_codes);
                                return r;
                            }, 'New recovery codes issued')}>Regenerate recovery codes</Button>
                            <Button variant="destructive" disabled={busy || !password || !code} onClick={() => void run(
                                () => api.disableMfa(password, code.trim()), 'MFA disabled')}>Disable MFA</Button>
                        </div>
                    </form>
                )}
            </CardContent>
        </Card>
    );
}
