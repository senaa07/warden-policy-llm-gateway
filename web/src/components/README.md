# Web design base

Use only these tokens and components. No raw palette classes, hex or oklch. Light and dark follow the system (`dark:` is the media query).

## Colour tokens (Tailwind: `bg-*`, `text-*`, `border-*`)
- `background` page, `card` surfaces, `foreground` text, `muted`/`muted-foreground` quiet areas and text, `accent` hover and current item.
- `primary` main action and current place. `destructive` denied, failed, revoked, dangerous action.
- `success` allowed/approved/completed/active. `warning` waiting/pending/expiring/quarantined. `info` running/working.
- Each tone: `X` (text/icon on card, or solid fill with `X-foreground`), `X-soft` with `X-soft-foreground` (badges, alerts).
- `border` dividers, `input` control edges, `ring` focus. Focus outline is global.

## Motion (only these; reduced motion is handled globally)
`animate-enter` fade+rise, `animate-item` new list item, `animate-running` pulse for something running, `<div className="progress-shimmer" />` indeterminate bar. Routes already animate in.

## Components (`@/components/ui/...`, `ErrorState` in `@/app/ErrorState`)
- Button: `<Button variant="outline" size="sm" loading={m.isPending}><Icon aria-hidden="true" />Save</Button>` (default|destructive|outline|secondary|ghost|link; default|sm|lg|icon|icon-sm)
- Input, Textarea, Label, Checkbox: `<Label htmlFor="id">Name</Label><Input id="id" />`
- PasswordInput: `<PasswordInput id="pw" autoComplete="new-password" value={v} onChange={...} />`
- Card, CardHeader, CardTitle, CardDescription, CardAction, CardContent, CardFooter: `<Card><CardHeader><CardTitle>T</CardTitle></CardHeader><CardContent/></Card>`
- Badge: `<Badge variant="warning">expires soon</Badge>` (default|secondary|outline|destructive|success|warning|info)
- StatusBadge (every status word; text stays as given): `<StatusBadge status={run.status} />`, `<StatusBadge status="denied CODE" />`
- Alert: `<Alert variant="info"><AlertTitle>T</AlertTitle><AlertDescription>text</AlertDescription></Alert>` (icon by variant, `icon={false}`; only destructive has role="alert")
- Table, TableHeader, TableBody, TableRow, TableHead, TableCell, TableCaption: scrolls sideways inside its own bordered box.
- Tabs, TabsList, TabsTrigger, TabsContent: `<Tabs value={s} onValueChange={set}><TabsList><TabsTrigger value="a">a</TabsTrigger></TabsList></Tabs>`
- PageHeader (the h1): `<PageHeader title="My runs" description="One line." actions={<Button>..</Button>} />`
- Skeleton / TableSkeleton (role="status", "Loading"): `<Skeleton lines={3} />`, `<TableSkeleton rows={5} cols={4} />`
- EmptyState: `<EmptyState icon={Inbox} title="No runs yet" action={<Button asChild><Link to="/">Ask a question</Link></Button>}>What to do.</EmptyState>`
- Time: `<Time iso={r.started_at} />` ("5 minutes ago"), `<Time iso={x} mode="local" />`; ISO in `title`; nothing when empty.
- SuccessNote: `{m.isSuccess && <SuccessNote>Cache cleared.</SuccessNote>}`
- ErrorState: `<ErrorState error={q.error} onRetry={() => void q.refetch()} />`
- Admin pages: `AdminError`, `ConfirmPanel` from `@/pages/admin/AdminLayout`.

Shell: the page column is `max-w-6xl`; a view renders `<div className="flex flex-col gap-4">` with a PageHeader first. Grid children need `min-w-0` to avoid sideways scroll.
