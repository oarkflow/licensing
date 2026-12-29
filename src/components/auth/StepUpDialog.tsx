import { useEffect, useRef, useState } from 'react';
import api, { setStepUpHandler } from '@/services/api';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import {
    Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from '@/components/ui/dialog';

/**
 * Step-up re-authentication prompt. The API layer calls the registered
 * handler when the server returns 403 {code:"step_up_required"}; on success
 * the original request is retried once. Never rendered unless triggered.
 */
export function StepUpDialog() {
    const [open, setOpen] = useState(false);
    const [code, setCode] = useState('');
    const [error, setError] = useState('');
    const [busy, setBusy] = useState(false);
    const pending = useRef<{ challengeId: string; resolve: (ok: boolean) => void } | null>(null);

    useEffect(() => {
        setStepUpHandler((challengeId) => new Promise<boolean>((resolve) => {
            pending.current = { challengeId, resolve };
            setCode(''); setError(''); setOpen(true);
        }));
        return () => setStepUpHandler(null);
    }, []);

    const finish = (ok: boolean) => {
        setOpen(false);
        pending.current?.resolve(ok);
        pending.current = null;
    };

    const submit = async (e: React.FormEvent) => {
        e.preventDefault();
        if (!pending.current) return;
        setBusy(true); setError('');
        const r = await api.stepUp(pending.current.challengeId, code.trim());
        setBusy(false);
        if (r.success) finish(true);
        else setError(r.error || 'Invalid code');
    };

    return (
        <Dialog open={open} onOpenChange={(o) => { if (!o) finish(false); }}>
            <DialogContent>
                <DialogHeader>
                    <DialogTitle>Confirm it's you</DialogTitle>
                    <DialogDescription>
                        This action needs fresh verification. Enter your authenticator
                        code (or a recovery code).
                    </DialogDescription>
                </DialogHeader>
                <form onSubmit={submit} className="space-y-4">
                    {error && <div className="border-l-2 border-destructive bg-muted px-3 py-2 text-xs text-destructive">{error}</div>}
                    <div className="space-y-1.5">
                        <Label htmlFor="stepup-code">Code</Label>
                        <Input id="stepup-code" value={code} onChange={(e) => setCode(e.target.value)}
                            autoComplete="one-time-code" autoFocus required />
                    </div>
                    <DialogFooter>
                        <Button type="button" variant="outline" onClick={() => finish(false)}>Cancel</Button>
                        <Button type="submit" disabled={busy}>{busy ? 'Verifying…' : 'Verify'}</Button>
                    </DialogFooter>
                </form>
            </DialogContent>
        </Dialog>
    );
}
