import { useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { User, Lock, ShieldCheck } from 'lucide-react';
import api from '@/services/api';
import { Button } from '@/components/ui/button';
import {
    Card,
    CardContent,
    CardDescription,
    CardHeader,
    CardTitle,
} from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Separator } from '@/components/ui/separator';
import { useToast } from '@/hooks/use-toast';
import { useAuth } from '@/contexts/AuthContext';
import { Badge } from '@/components/ui/badge';
import { MfaPanel } from '@/components/auth/MfaPanel';

export function ProfilePage() {
    const { toast } = useToast();
    const { user, refreshSession } = useAuth();

    const [username, setUsername] = useState(user?.username || '');
    const [currentPassword, setCurrentPassword] = useState('');
    const [newPassword, setNewPassword] = useState('');
    const [confirmPassword, setConfirmPassword] = useState('');

    const updateMutation = useMutation({
        mutationFn: (data: { username: string }) => api.updateProfile(data),
        onSuccess: () => {
            refreshSession();
            toast({ title: 'Profile updated successfully' });
        },
        onError: (error) => {
            toast({
                title: 'Failed to update profile',
                description: error instanceof Error ? error.message : 'Unknown error',
                variant: 'destructive',
            });
        },
    });

    const changePasswordMutation = useMutation({
        mutationFn: ({
            current,
            newPass,
        }: {
            current: string;
            newPass: string;
        }) => api.changePassword(current, newPass),
        onSuccess: () => {
            toast({ title: 'Password changed successfully' });
            setCurrentPassword('');
            setNewPassword('');
            setConfirmPassword('');
        },
        onError: (error) => {
            toast({
                title: 'Failed to change password',
                description: error instanceof Error ? error.message : 'Unknown error',
                variant: 'destructive',
            });
        },
    });

    const handleUpdateProfile = (e: React.FormEvent) => {
        e.preventDefault();
        updateMutation.mutate({ username });
    };

    const handleChangePassword = (e: React.FormEvent) => {
        e.preventDefault();
        if (newPassword !== confirmPassword) {
            toast({
                title: 'Passwords do not match',
                variant: 'destructive',
            });
            return;
        }
        changePasswordMutation.mutate({
            current: currentPassword,
            newPass: newPassword,
        });
    };

    return (
        <div className="space-y-8">
            <div className="space-y-3">
                <Badge variant="secondary" className="rounded-full border bg-muted px-4 py-1 text-xs uppercase tracking-[0.4em] text-muted-foreground">
                    Operator profile
                </Badge>
                <div>
                    <h1 className="text-4xl font-semibold tracking-tight">Identity & Security</h1>
                    <p className="text-muted-foreground">
                        Keep your mission control credentials crisp and compliant.
                    </p>
                </div>
            </div>

            <div className="grid gap-6 lg:grid-cols-[1.2fr_1fr]">
                <Card className=" rounded-md border">
                    <CardHeader>
                        <CardTitle className="flex items-center gap-2 text-2xl">
                            <User className="h-5 w-5 text-primary" />
                            Account Details
                        </CardTitle>
                        <CardDescription>
                            Update the operator handle displayed across the dashboard
                        </CardDescription>
                    </CardHeader>
                    <CardContent>
                        <form onSubmit={handleUpdateProfile} className="space-y-5">
                            <div className="space-y-2">
                                <Label htmlFor="username">Username</Label>
                                <Input
                                    id="username"
                                    value={username}
                                    onChange={(e) => setUsername(e.target.value)}
                                    required
                                    className="h-11 rounded-md border bg-muted"
                                />
                            </div>
                            <Button
                                type="submit"
                                disabled={updateMutation.isPending}
                                className="rounded-md"
                            >
                                {updateMutation.isPending ? 'Saving...' : 'Save Changes'}
                            </Button>
                        </form>
                    </CardContent>
                </Card>

                <Card className=" rounded-md border">
                    <CardHeader>
                        <CardTitle className="flex items-center gap-2 text-2xl">
                            <Lock className="h-5 w-5 text-secondary" />
                            Change Password
                        </CardTitle>
                        <CardDescription>
                            Rotate secrets frequently to keep the command center hardened
                        </CardDescription>
                    </CardHeader>
                    <CardContent>
                        <form onSubmit={handleChangePassword} className="space-y-4">
                            <div className="space-y-2">
                                <Label htmlFor="currentPassword">Current Password</Label>
                                <Input
                                    id="currentPassword"
                                    type="password"
                                    value={currentPassword}
                                    onChange={(e) => setCurrentPassword(e.target.value)}
                                    required
                                    className="h-11 rounded-md border bg-muted"
                                />
                            </div>

                            <Separator className="bg-border" />

                            <div className="space-y-2">
                                <Label htmlFor="newPassword">New Password</Label>
                                <Input
                                    id="newPassword"
                                    type="password"
                                    value={newPassword}
                                    onChange={(e) => setNewPassword(e.target.value)}
                                    required
                                    className="h-11 rounded-md border bg-muted"
                                />
                            </div>

                            <div className="space-y-2">
                                <Label htmlFor="confirmPassword">Confirm New Password</Label>
                                <Input
                                    id="confirmPassword"
                                    type="password"
                                    value={confirmPassword}
                                    onChange={(e) => setConfirmPassword(e.target.value)}
                                    required
                                    className="h-11 rounded-md border bg-muted"
                                />
                            </div>

                            <Button
                                type="submit"
                                disabled={changePasswordMutation.isPending}
                                className="rounded-md"
                            >
                                {changePasswordMutation.isPending
                                    ? 'Changing...'
                                    : 'Change Password'}
                            </Button>
                        </form>
                    </CardContent>
                </Card>
            </div>

            {new URLSearchParams(window.location.search).has('mfa_enrollment_required') && (
                <div className="border-l-2 border-destructive bg-muted px-3 py-2 text-xs text-destructive">
                    Two-factor enrollment is required for your role before using the admin API. Enroll below.
                </div>
            )}
            {new URLSearchParams(window.location.search).get('oidc') === 'linked' && (
                <div className="border-l-2 border-primary bg-muted px-3 py-2 text-xs">
                    SSO identity linked to this account.
                </div>
            )}
            <MfaPanel />

            <Card className=" rounded-md border">
                <CardHeader className="flex flex-col gap-2 text-sm text-muted-foreground">
                    <CardTitle className="flex items-center gap-2 text-lg">
                        <ShieldCheck className="h-5 w-5 text-primary" />
                        Session integrity
                    </CardTitle>
                    <CardDescription>
                        {user?.username} · role {user?.role || 'least-privilege (server-assigned)'}
                        {user?.auth_methods?.length ? ` · signed in via ${user.auth_methods.join('+')}` : ''}
                        {user?.mfa ? ` · MFA ${user.mfa.enabled ? 'enrolled' : user.mfa.required ? 'enrollment required' : 'not enrolled'}` : ''}
                        {user?.mfa_verified ? ' · MFA verified this session' : ''}
                    </CardDescription>
                </CardHeader>
            </Card>
        </div>
    );
}
