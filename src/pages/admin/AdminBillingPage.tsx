import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, CreditCard, Eye, Play, Plus, RefreshCw, Search, Star, X } from 'lucide-react';
import api from '@/services/api';
import type { BillingInvoice, PaymentGatewayConfig, PaymentMethod } from '@/types/api';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { Switch } from '@/components/ui/switch';
import { useToast } from '@/hooks/use-toast';

const cents = (amount: number, currency: string) =>
    new Intl.NumberFormat(undefined, { style: 'currency', currency: currency || 'USD' }).format((amount || 0) / 100);

const date = (value?: string) => value ? new Date(value).toLocaleDateString() : '-';

export function AdminBillingPage() {
    const queryClient = useQueryClient();
    const { toast } = useToast();
    const [gatewayOpen, setGatewayOpen] = useState(false);
    const [selectedInvoiceID, setSelectedInvoiceID] = useState('');
    const [invoiceFilter, setInvoiceFilter] = useState({ subscription_id: '', client_id: '' });
    const emptyGatewayForm = {
        name: '',
        provider: 'manual',
        environment: 'test',
        enabled: false,
        supports_recurring: true,
        requires_approval: false,
        // Write-only secrets: sent on save, never read back (the API
        // redacts them; only has_webhook_secret comes back).
        api_key: '',
        webhook_secret: '',
        publishable_key: '',
        api_base_url: '',
        api_version: '',
    };
    const [gatewayForm, setGatewayForm] = useState(emptyGatewayForm);

    const gatewaysQuery = useQuery({ queryKey: ['billing-gateways'], queryFn: () => api.listBillingGateways() });
    const approvalsQuery = useQuery({ queryKey: ['billing-approvals'], queryFn: () => api.listBillingApprovals('pending') });
    const invoicesQuery = useQuery({
        queryKey: ['billing-invoices', invoiceFilter],
        queryFn: () => api.listBillingInvoices(invoiceFilter),
        enabled: Boolean(invoiceFilter.subscription_id || invoiceFilter.client_id),
    });
    const invoiceDetailQuery = useQuery({
        queryKey: ['billing-invoice-detail', selectedInvoiceID],
        queryFn: () => api.getBillingInvoice(selectedInvoiceID),
        enabled: Boolean(selectedInvoiceID),
    });
    const paymentMethodsQuery = useQuery({
        queryKey: ['billing-payment-methods', invoiceFilter.client_id],
        queryFn: () => api.listPaymentMethods(invoiceFilter.client_id),
        enabled: Boolean(invoiceFilter.client_id),
    });

    const gateways = gatewaysQuery.data?.data || [];
    const approvals = approvalsQuery.data?.data || [];
    const invoices = invoicesQuery.data?.data || [];
    const selectedInvoice = invoiceDetailQuery.data?.data?.invoice;
    const attempts = invoiceDetailQuery.data?.data?.attempts || [];
    const paymentMethods = paymentMethodsQuery.data?.data || [];

    const createGateway = useMutation({
        mutationFn: (form: typeof emptyGatewayForm) => {
            const config: Record<string, string> = {};
            for (const key of ['api_key', 'webhook_secret', 'publishable_key', 'api_base_url', 'api_version'] as const) {
                const value = form[key].trim();
                if (value) config[key] = value;
            }
            const payload: Partial<PaymentGatewayConfig> = {
                name: form.name,
                provider: form.provider,
                environment: form.environment,
                enabled: form.enabled,
                supports_recurring: form.supports_recurring,
                requires_approval: form.requires_approval,
                config,
            };
            return api.createBillingGateway(payload);
        },
        onSuccess: () => {
            queryClient.invalidateQueries({ queryKey: ['billing-gateways'] });
            setGatewayOpen(false);
            setGatewayForm(emptyGatewayForm);
            toast({ title: 'Gateway saved' });
        },
        onError: (error: Error) => {
            toast({ title: 'Gateway not saved', description: error.message, variant: 'destructive' });
        },
    });

    const runJob = useMutation({
        mutationFn: (action: 'generate_invoices' | 'process_due' | 'queue_reminders') => api.runBillingJob(action),
        onSuccess: (res) => {
            toast({ title: 'Billing job complete', description: JSON.stringify(res.data) });
            queryClient.invalidateQueries({ queryKey: ['billing-invoices'] });
            queryClient.invalidateQueries({ queryKey: ['billing-approvals'] });
        },
    });

    const payInvoice = useMutation({
        mutationFn: (invoice: BillingInvoice) => api.markBillingInvoicePaid(invoice.id),
        onSuccess: () => {
            queryClient.invalidateQueries({ queryKey: ['billing-invoices'] });
            queryClient.invalidateQueries({ queryKey: ['billing-invoice-detail'] });
            toast({ title: 'Invoice marked paid' });
        },
    });

    const updatePaymentMethod = useMutation({
        mutationFn: ({ id, action }: { id: string; action: 'enable' | 'disable' | 'default' }) => api.updatePaymentMethod(id, action),
        onSuccess: () => {
            queryClient.invalidateQueries({ queryKey: ['billing-payment-methods'] });
            toast({ title: 'Payment method updated' });
        },
    });

    const decideApproval = useMutation({
        mutationFn: ({ id, action }: { id: string; action: 'approve' | 'reject' }) => api.decideBillingApproval(id, action),
        onSuccess: () => {
            queryClient.invalidateQueries({ queryKey: ['billing-approvals'] });
            toast({ title: 'Approval updated' });
        },
    });

    return (
        <div className="space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                    <h1 className="text-3xl font-bold tracking-tight">Billing</h1>
                    <p className="text-muted-foreground">Manage recurring collection, approvals, gateways, and invoice operations.</p>
                </div>
                <Button onClick={() => setGatewayOpen(true)}>
                    <Plus className="mr-2 h-4 w-4" />
                    Gateway
                </Button>
            </div>

            <div className="grid gap-3 md:grid-cols-3">
                {[
                    ['generate_invoices', 'Generate Invoices'],
                    ['process_due', 'Process Due'],
                    ['queue_reminders', 'Queue Reminders'],
                ].map(([action, label]) => (
                    <Button key={action} variant="outline" onClick={() => runJob.mutate(action as 'generate_invoices' | 'process_due' | 'queue_reminders')}>
                        <Play className="mr-2 h-4 w-4" />
                        {label}
                    </Button>
                ))}
            </div>

            <div className="grid gap-4 lg:grid-cols-2">
                <Card>
                    <CardHeader className="flex flex-row items-center justify-between space-y-0">
                        <CardTitle className="text-base">Gateways</CardTitle>
                        <RefreshCw className="h-4 w-4 text-muted-foreground" />
                    </CardHeader>
                    <CardContent>
                        <Table>
                            <TableHeader>
                                <TableRow>
                                    <TableHead>Name</TableHead>
                                    <TableHead>Provider</TableHead>
                                    <TableHead>Status</TableHead>
                                </TableRow>
                            </TableHeader>
                            <TableBody>
                                {gateways.map((gateway) => (
                                    <TableRow key={gateway.id}>
                                        <TableCell className="font-medium">{gateway.name}</TableCell>
                                        <TableCell>{gateway.provider}</TableCell>
                                        <TableCell>
                                            <Badge variant={gateway.enabled ? 'default' : 'secondary'}>{gateway.enabled ? 'enabled' : 'disabled'}</Badge>
                                        </TableCell>
                                    </TableRow>
                                ))}
                                {gateways.length === 0 && (
                                    <TableRow><TableCell colSpan={3} className="text-muted-foreground">No gateways configured.</TableCell></TableRow>
                                )}
                            </TableBody>
                        </Table>
                    </CardContent>
                </Card>

                <Card>
                    <CardHeader>
                        <CardTitle className="text-base">Approval Queue</CardTitle>
                    </CardHeader>
                    <CardContent className="space-y-2">
                        {approvals.map((approval) => (
                            <div key={approval.id} className="flex items-center justify-between gap-3 border-b pb-2 last:border-0">
                                <div className="min-w-0">
                                    <p className="truncate text-sm font-medium">{approval.subject_type}: {approval.subject_id}</p>
                                    <p className="truncate text-xs text-muted-foreground">{approval.reason || approval.client_id || 'Pending decision'}</p>
                                </div>
                                <div className="flex gap-1">
                                    <Button size="icon" variant="outline" onClick={() => decideApproval.mutate({ id: approval.id, action: 'approve' })}>
                                        <Check className="h-4 w-4" />
                                    </Button>
                                    <Button size="icon" variant="outline" onClick={() => decideApproval.mutate({ id: approval.id, action: 'reject' })}>
                                        <X className="h-4 w-4" />
                                    </Button>
                                </div>
                            </div>
                        ))}
                        {approvals.length === 0 && <p className="text-sm text-muted-foreground">No pending approvals.</p>}
                    </CardContent>
                </Card>
            </div>

            <Card>
                <CardHeader>
                    <CardTitle className="text-base">Invoices</CardTitle>
                </CardHeader>
                <CardContent className="space-y-4">
                    <div className="grid gap-2 md:grid-cols-[1fr_1fr_auto]">
                        <Input placeholder="Subscription ID" value={invoiceFilter.subscription_id} onChange={(e) => setInvoiceFilter((prev) => ({ ...prev, subscription_id: e.target.value }))} />
                        <Input placeholder="Client ID" value={invoiceFilter.client_id} onChange={(e) => setInvoiceFilter((prev) => ({ ...prev, client_id: e.target.value }))} />
                        <Button variant="outline" onClick={() => invoicesQuery.refetch()}>
                            <Search className="mr-2 h-4 w-4" />
                            Search
                        </Button>
                    </div>
                    <Table>
                        <TableHeader>
                            <TableRow>
                                <TableHead>Invoice</TableHead>
                                <TableHead>Status</TableHead>
                                <TableHead>Amount</TableHead>
                                <TableHead>Due</TableHead>
                                <TableHead className="text-right">Action</TableHead>
                            </TableRow>
                        </TableHeader>
                        <TableBody>
                            {invoices.map((invoice) => (
                                <TableRow key={invoice.id}>
                                    <TableCell className="font-mono text-xs">{invoice.id}</TableCell>
                                    <TableCell><Badge variant={invoice.status === 'paid' ? 'default' : 'secondary'}>{invoice.status}</Badge></TableCell>
                                    <TableCell>{cents(invoice.total_amount, invoice.currency)}</TableCell>
                                    <TableCell>{date(invoice.due_at)}</TableCell>
                                    <TableCell className="text-right">
                                        <Button size="sm" variant="ghost" onClick={() => setSelectedInvoiceID(invoice.id)}>
                                            <Eye className="mr-2 h-4 w-4" />
                                            View
                                        </Button>
                                        {invoice.status !== 'paid' && (
                                            <Button size="sm" variant="outline" onClick={() => payInvoice.mutate(invoice)}>
                                                <CreditCard className="mr-2 h-4 w-4" />
                                                Paid
                                            </Button>
                                        )}
                                    </TableCell>
                                </TableRow>
                            ))}
                            {invoices.length === 0 && (
                                <TableRow><TableCell colSpan={5} className="text-muted-foreground">Search by subscription or client to view invoices.</TableCell></TableRow>
                            )}
                        </TableBody>
                    </Table>
                </CardContent>
            </Card>

            <div className="grid gap-4 lg:grid-cols-2">
                <Card>
                    <CardHeader>
                        <CardTitle className="text-base">Billing Timeline</CardTitle>
                    </CardHeader>
                    <CardContent className="space-y-3">
                        {selectedInvoice ? (
                            <>
                                <div className="grid gap-2 text-sm sm:grid-cols-2">
                                    <div>
                                        <p className="text-xs text-muted-foreground">Invoice</p>
                                        <p className="font-mono text-xs">{selectedInvoice.id}</p>
                                    </div>
                                    <div>
                                        <p className="text-xs text-muted-foreground">Period</p>
                                        <p>{date(selectedInvoice.period_start)} - {date(selectedInvoice.period_end)}</p>
                                    </div>
                                    <div>
                                        <p className="text-xs text-muted-foreground">Subtotal</p>
                                        <p>{cents(selectedInvoice.subtotal_amount, selectedInvoice.currency)}</p>
                                    </div>
                                    <div>
                                        <p className="text-xs text-muted-foreground">Discount / Tax</p>
                                        <p>{cents(selectedInvoice.discount_amount, selectedInvoice.currency)} / {cents(selectedInvoice.tax_amount, selectedInvoice.currency)}</p>
                                    </div>
                                </div>
                                <Table>
                                    <TableHeader>
                                        <TableRow>
                                            <TableHead>Attempt</TableHead>
                                            <TableHead>Status</TableHead>
                                            <TableHead>When</TableHead>
                                        </TableRow>
                                    </TableHeader>
                                    <TableBody>
                                        {attempts.map((attempt) => (
                                            <TableRow key={attempt.id}>
                                                <TableCell className="font-mono text-xs">{attempt.gateway_payment_intent_id || attempt.id}</TableCell>
                                                <TableCell><Badge variant={attempt.status === 'succeeded' ? 'default' : 'secondary'}>{attempt.status}</Badge></TableCell>
                                                <TableCell>{date(attempt.attempted_at)}</TableCell>
                                            </TableRow>
                                        ))}
                                        {attempts.length === 0 && (
                                            <TableRow><TableCell colSpan={3} className="text-muted-foreground">No payment attempts recorded.</TableCell></TableRow>
                                        )}
                                    </TableBody>
                                </Table>
                            </>
                        ) : (
                            <p className="text-sm text-muted-foreground">Select an invoice to inspect attempts, reminders, and approval context.</p>
                        )}
                    </CardContent>
                </Card>

                <Card>
                    <CardHeader>
                        <CardTitle className="text-base">Customer Payment Methods</CardTitle>
                    </CardHeader>
                    <CardContent>
                        <Table>
                            <TableHeader>
                                <TableRow>
                                    <TableHead>Method</TableHead>
                                    <TableHead>Status</TableHead>
                                    <TableHead className="text-right">Action</TableHead>
                                </TableRow>
                            </TableHeader>
                            <TableBody>
                                {paymentMethods.map((method: PaymentMethod) => (
                                    <TableRow key={method.id}>
                                        <TableCell>
                                            <div className="font-medium">{method.display_name || method.type}</div>
                                            <div className="text-xs text-muted-foreground">{method.gateway_id}{method.is_default ? ' · default' : ''}</div>
                                        </TableCell>
                                        <TableCell><Badge variant={method.status === 'active' ? 'default' : 'secondary'}>{method.status}</Badge></TableCell>
                                        <TableCell className="space-x-1 text-right">
                                            <Button size="icon" variant="outline" onClick={() => updatePaymentMethod.mutate({ id: method.id, action: 'default' })} disabled={method.is_default}>
                                                <Star className="h-4 w-4" />
                                            </Button>
                                            {method.status === 'disabled' ? (
                                                <Button size="icon" variant="outline" onClick={() => updatePaymentMethod.mutate({ id: method.id, action: 'enable' })}>
                                                    <Check className="h-4 w-4" />
                                                </Button>
                                            ) : (
                                                <Button size="icon" variant="outline" onClick={() => updatePaymentMethod.mutate({ id: method.id, action: 'disable' })}>
                                                    <X className="h-4 w-4" />
                                                </Button>
                                            )}
                                        </TableCell>
                                    </TableRow>
                                ))}
                                {paymentMethods.length === 0 && (
                                    <TableRow><TableCell colSpan={3} className="text-muted-foreground">Search by client to view payment methods.</TableCell></TableRow>
                                )}
                            </TableBody>
                        </Table>
                    </CardContent>
                </Card>
            </div>

            <Dialog open={gatewayOpen} onOpenChange={setGatewayOpen}>
                <DialogContent>
                    <DialogHeader><DialogTitle>Billing Gateway</DialogTitle></DialogHeader>
                    <div className="grid gap-4 py-2">
                        <div className="grid gap-2">
                            <Label>Name</Label>
                            <Input value={gatewayForm.name} onChange={(e) => setGatewayForm((prev) => ({ ...prev, name: e.target.value }))} />
                        </div>
                        <div className="grid gap-2">
                            <Label>Provider</Label>
                            <Select value={gatewayForm.provider} onValueChange={(provider) => setGatewayForm((prev) => ({ ...prev, provider }))}>
                                <SelectTrigger><SelectValue /></SelectTrigger>
                                <SelectContent>
                                    <SelectItem value="manual">Manual</SelectItem>
                                    <SelectItem value="stripe">Stripe</SelectItem>
                                    <SelectItem value="paypal">PayPal</SelectItem>
                                </SelectContent>
                            </Select>
                        </div>
                        <div className="grid gap-2">
                            <Label>Environment</Label>
                            <Select value={gatewayForm.environment} onValueChange={(environment) => setGatewayForm((prev) => ({ ...prev, environment }))}>
                                <SelectTrigger><SelectValue /></SelectTrigger>
                                <SelectContent>
                                    <SelectItem value="test">Test</SelectItem>
                                    <SelectItem value="live">Live</SelectItem>
                                </SelectContent>
                            </Select>
                        </div>
                        <div className="grid gap-2">
                            <Label>API key (secret, write-only)</Label>
                            <Input type="password" autoComplete="new-password" placeholder="sk_… (never shown again)"
                                value={gatewayForm.api_key} onChange={(e) => setGatewayForm((prev) => ({ ...prev, api_key: e.target.value }))} />
                        </div>
                        <div className="grid gap-2">
                            <Label>Webhook secret (write-only, required to enable)</Label>
                            <Input type="password" autoComplete="new-password" placeholder="whsec_… (never shown again)"
                                value={gatewayForm.webhook_secret} onChange={(e) => setGatewayForm((prev) => ({ ...prev, webhook_secret: e.target.value }))} />
                        </div>
                        <div className="grid gap-2">
                            <Label>Publishable key</Label>
                            <Input value={gatewayForm.publishable_key} onChange={(e) => setGatewayForm((prev) => ({ ...prev, publishable_key: e.target.value }))} />
                        </div>
                        <div className="grid gap-2">
                            <Label>API base URL (optional; live must be api.stripe.com)</Label>
                            <Input placeholder="https://api.stripe.com" value={gatewayForm.api_base_url}
                                onChange={(e) => setGatewayForm((prev) => ({ ...prev, api_base_url: e.target.value }))} />
                        </div>
                        <div className="grid gap-2">
                            <Label>API version (optional)</Label>
                            <Input placeholder="2024-06-20" value={gatewayForm.api_version}
                                onChange={(e) => setGatewayForm((prev) => ({ ...prev, api_version: e.target.value }))} />
                        </div>
                        <div className="flex items-center justify-between">
                            <Label>Enabled</Label>
                            <Switch checked={gatewayForm.enabled} onCheckedChange={(enabled) => setGatewayForm((prev) => ({ ...prev, enabled }))} />
                        </div>
                        <div className="flex items-center justify-between">
                            <Label>Requires approval</Label>
                            <Switch checked={gatewayForm.requires_approval} onCheckedChange={(requires_approval) => setGatewayForm((prev) => ({ ...prev, requires_approval }))} />
                        </div>
                    </div>
                    <DialogFooter>
                        <Button onClick={() => createGateway.mutate(gatewayForm)}>Save</Button>
                    </DialogFooter>
                </DialogContent>
            </Dialog>
        </div>
    );
}
