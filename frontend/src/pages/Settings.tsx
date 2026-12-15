import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Trash2, UserPlus } from "lucide-react";
import { type FormEvent, useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { toast } from "sonner";
import { ErrorState, Pagination, Spinner } from "@/components/common";
import { Button } from "@/components/ui/button";
import { ConfirmDialog, Dialog, DialogContent, Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/overlay";
import { Alert, Badge, Card, CardContent, CardDescription, CardHeader, CardTitle, Field, Input, PageHeader, Progress, Select } from "@/components/ui/primitives";
import { api, errorMessage, setAccessToken } from "@/lib/api";
import { useAuth, useWorkspace } from "@/lib/auth";
import { useDocumentTitle } from "@/lib/hooks";
import type { AuditEvent, Member, Paged, Role, Usage } from "@/lib/types";
import { bytes, formatDate, humanize } from "@/lib/utils";
import { passwordProblems } from "./Auth";

function UsageCard() {
  const { id, path } = useWorkspace();
  const usage = useQuery({ queryKey: ["ws", id, "usage"], queryFn: () => api<Usage>(path("/usage")) });
  if (!usage.data) return null;
  const u = usage.data;
  const rows: [string, number, number, (n: number) => string][] = [
    ["Documents", u.documents, u.max_documents, String],
    ["Storage", u.storage_bytes, u.max_storage_bytes, bytes],
    ["Scans today", u.scans_today, u.scans_per_day, String],
    ["Exports today", u.exports_today, u.exports_per_day, String],
    ["AI requests today", u.ai_requests_today, u.ai_requests_per_day, String],
  ];
  return (
    <Card>
      <CardHeader>
        <CardTitle>Usage and limits</CardTitle>
        <CardDescription>Daily limits reset at midnight UTC.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        {rows.map(([label, used, max, fmt]) => (
          <div key={label}>
            <div className="mb-1 flex justify-between text-sm">
              <span>{label}</span>
              <span className="tabular-nums text-muted-foreground">
                {fmt(used)} / {fmt(max)}
              </span>
            </div>
            <Progress value={max ? Math.min(1, used / max) : 0} label={label} />
          </div>
        ))}
      </CardContent>
    </Card>
  );
}

function WorkspaceTab() {
  const { reload, workspaces, selectWorkspace } = useAuth();
  const { workspace, path, can } = useWorkspace();
  const navigate = useNavigate();
  const [name, setName] = useState(workspace.name);
  const [deleting, setDeleting] = useState(false);
  useEffect(() => setName(workspace.name), [workspace.name]);
  const patch = useMutation({
    mutationFn: (body: { name?: string }) => api(path(""), { method: "PATCH", body }),
    onSuccess: async () => {
      await reload();
      toast.success("Workspace saved");
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const remove = useMutation({
    mutationFn: () => api(path(""), { method: "DELETE" }),
    onSuccess: async () => {
      setDeleting(false);
      const next = workspaces.find((w) => w.id !== workspace.id);
      await reload();
      if (next) selectWorkspace(next.id);
      navigate("/app");
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const admin = can("admin");
  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle>Workspace</CardTitle>
          <CardDescription>Documents, findings, exports, custom patterns and audit logs never cross workspace boundaries.</CardDescription>
        </CardHeader>
        <CardContent>
          <form
            className="flex max-w-lg gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              patch.mutate({ name });
            }}
          >
            <Input value={name} onChange={(e) => setName(e.target.value)} readOnly={!admin} maxLength={120} aria-label="Workspace name" />
            {admin && (
              <Button type="submit" disabled={!name.trim() || name === workspace.name} loading={patch.isPending}>
                Save
              </Button>
            )}
          </form>
          <p className="mt-3 text-sm text-muted-foreground">
            AI, retention and detection settings are on the{" "}
            <Link to="/app/privacy" className="text-accent underline-offset-4 hover:underline">
              Privacy settings
            </Link>{" "}
            page.
          </p>
        </CardContent>
      </Card>
      <UsageCard />
      {workspace.role === "owner" && (
        <Card className="border-danger/40">
          <CardHeader>
            <CardTitle>Delete workspace</CardTitle>
            <CardDescription>Deletes every document, finding, export, custom pattern and AI result in it. Stored files are crypto-shredded.</CardDescription>
          </CardHeader>
          <CardContent>
            <Button variant="destructive" onClick={() => setDeleting(true)}>
              Delete workspace
            </Button>
          </CardContent>
        </Card>
      )}
      <ConfirmDialog
        open={deleting}
        onOpenChange={setDeleting}
        title={`Delete “${workspace.name}”?`}
        description="Everything in this workspace is deleted permanently for every member. This cannot be undone."
        confirmLabel="Delete workspace"
        onConfirm={() => remove.mutate()}
        loading={remove.isPending}
      />
    </div>
  );
}

function MembersTab() {
  const { user, reload } = useAuth();
  const navigate = useNavigate();
  const { id, path, can, workspace } = useWorkspace();
  const qc = useQueryClient();
  const members = useQuery({ queryKey: ["ws", id, "members"], queryFn: () => api<Member[]>(path("/members")) });
  const roles = useQuery({ queryKey: ["roles"], queryFn: () => api<{ role: Role; description: string }[]>("/api/auth/roles"), staleTime: Infinity });
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<Role>("member");
  const [removing, setRemoving] = useState<Member | null>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ["ws", id, "members"] });
  const add = useMutation({
    mutationFn: () => api(path("/members"), { body: { email, role } }),
    onSuccess: () => {
      setEmail("");
      refresh();
      toast.success("Member added");
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const change = useMutation({
    mutationFn: ({ m, r }: { m: Member; r: Role }) => api(path(`/members/${m.id}`), { method: "PATCH", body: { role: r } }),
    onSuccess: refresh,
    onError: (e) => {
      toast.error(errorMessage(e));
      refresh();
    },
  });
  const remove = useMutation({
    mutationFn: (m: Member) => api(path(`/members/${m.id}`), { method: "DELETE" }),
    onSuccess: async (_, m) => {
      setRemoving(null);
      if (m.user_id === user?.id) {
        await reload();
        navigate("/app");
      } else refresh();
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const admin = can("admin");
  const assignable: Role[] = workspace.role === "owner" ? ["owner", "admin", "member", "viewer"] : ["member", "viewer"];
  const submit = (e: FormEvent) => {
    e.preventDefault();
    add.mutate();
  };
  return (
    <div className="space-y-6">
      {admin && (
        <Card className="p-5">
          <form onSubmit={submit} className="flex flex-wrap items-end gap-2">
            <Field label="Email of an existing PrivacyLens account" htmlFor="member-email" className="min-w-64 flex-1">
              <Input id="member-email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
            </Field>
            <Field label="Role" htmlFor="member-role">
              <Select id="member-role" value={role} onChange={(e) => setRole(e.target.value as Role)} className="w-32">
                {assignable.map((r) => (
                  <option key={r} value={r}>
                    {humanize(r)}
                  </option>
                ))}
              </Select>
            </Field>
            <Button type="submit" loading={add.isPending}>
              <UserPlus /> Add member
            </Button>
          </form>
        </Card>
      )}
      <Card className="p-2">
        {members.isLoading ? (
          <Spinner />
        ) : members.isError ? (
          <ErrorState error={members.error} />
        ) : (
          <ul className="divide-y divide-border">
            {(members.data ?? []).map((m) => {
              const editable = admin && m.user_id !== user?.id && (workspace.role === "owner" || !["owner", "admin"].includes(m.role));
              return (
                <li key={m.id} className="flex flex-wrap items-center gap-3 px-3 py-2 text-sm">
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-medium">{m.full_name || m.email}</span>
                    <span className="block truncate text-xs text-muted-foreground">
                      {m.email} · since {formatDate(m.created_at)}
                    </span>
                  </span>
                  {editable ? (
                    <Select value={m.role} onChange={(e) => change.mutate({ m, r: e.target.value as Role })} className="w-32" aria-label={`Role of ${m.email}`}>
                      {assignable.map((r) => (
                        <option key={r} value={r}>
                          {humanize(r)}
                        </option>
                      ))}
                    </Select>
                  ) : (
                    <Badge className="capitalize">{m.role}</Badge>
                  )}
                  {(editable || m.user_id === user?.id) && (
                    <Button variant="ghost" size="sm" onClick={() => setRemoving(m)} aria-label={m.user_id === user?.id ? "Leave workspace" : `Remove ${m.email}`}>
                      <Trash2 />
                    </Button>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </Card>
      {roles.data && (
        <Card className="p-5">
          <h2 className="mb-2 text-sm font-semibold">Roles</h2>
          <dl className="space-y-1 text-sm">
            {roles.data.map((r) => (
              <div key={r.role} className="flex gap-2">
                <dt className="w-20 shrink-0 font-medium capitalize">{r.role}</dt>
                <dd className="text-muted-foreground">{r.description}</dd>
              </div>
            ))}
          </dl>
        </Card>
      )}
      <ConfirmDialog
        open={Boolean(removing)}
        onOpenChange={(o) => !o && setRemoving(null)}
        title={removing?.user_id === user?.id ? "Leave this workspace?" : `Remove ${removing?.email}?`}
        description="They lose access to this workspace's documents immediately."
        confirmLabel={removing?.user_id === user?.id ? "Leave" : "Remove"}
        onConfirm={() => removing && remove.mutate(removing)}
        loading={remove.isPending}
      />
    </div>
  );
}

function AuditTab() {
  const { id, path } = useWorkspace();
  const [offset, setOffset] = useState(0);
  const events = useQuery({
    queryKey: ["ws", id, "audit", offset],
    queryFn: () => api<Paged<AuditEvent>>(path(`/audit?limit=50&offset=${offset}`)),
    placeholderData: (prev) => prev,
  });
  if (events.isLoading) return <Spinner />;
  if (events.isError) return <ErrorState error={events.error} />;
  return (
    <Card className="p-2">
      <table className="w-full text-left text-sm">
        <thead className="text-xs text-muted-foreground">
          <tr>
            <th className="px-3 py-2 font-medium">When</th>
            <th className="px-3 py-2 font-medium">Who</th>
            <th className="px-3 py-2 font-medium">Action</th>
            <th className="hidden px-3 py-2 font-medium md:table-cell">Details</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border">
          {events.data!.items.map((e) => (
            <tr key={e.id}>
              <td className="whitespace-nowrap px-3 py-2 text-xs">{formatDate(e.created_at)}</td>
              <td className="px-3 py-2 text-xs">{e.actor ?? "—"}</td>
              <td className="px-3 py-2 font-mono text-xs">{e.action}</td>
              <td className="hidden max-w-md truncate px-3 py-2 font-mono text-xs text-muted-foreground md:table-cell" title={JSON.stringify(e.details)}>
                {Object.keys(e.details ?? {}).length ? JSON.stringify(e.details) : ""}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="px-2 pb-2">
        <Pagination total={events.data!.total} limit={50} offset={offset} onChange={setOffset} />
      </div>
    </Card>
  );
}

function ProfileTab() {
  const { user, reload } = useAuth();
  const [fullName, setFullName] = useState(user?.full_name ?? "");
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const problems = next ? passwordProblems(next) : [];
  const profile = useMutation({
    mutationFn: () => api("/api/auth/me", { method: "PATCH", body: { full_name: fullName } }),
    onSuccess: async () => {
      await reload();
      toast.success("Profile saved");
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const password = useMutation({
    mutationFn: () => api<{ access_token: string }>("/api/auth/change-password", { body: { current_password: current, new_password: next } }),
    onSuccess: (data) => {
      setAccessToken(data.access_token);
      setCurrent("");
      setNext("");
      toast.success("Password changed. Other sessions were signed out.");
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <Card className="p-5">
        <h2 className="font-semibold">Profile</h2>
        <form
          className="mt-4 space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            profile.mutate();
          }}
        >
          <Field label="Email" htmlFor="profile-email">
            <Input id="profile-email" value={user?.email ?? ""} readOnly />
          </Field>
          <Field label="Full name" htmlFor="profile-name">
            <Input id="profile-name" value={fullName} onChange={(e) => setFullName(e.target.value)} maxLength={200} />
          </Field>
          <Button type="submit" loading={profile.isPending}>
            Save profile
          </Button>
        </form>
      </Card>
      <Card className="p-5">
        <h2 className="font-semibold">Change password</h2>
        <form
          className="mt-4 space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            password.mutate();
          }}
        >
          <Field label="Current password" htmlFor="pw-current">
            <Input id="pw-current" type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} required />
          </Field>
          <Field label="New password" htmlFor="pw-new" error={problems.length ? `Needs ${problems.join(" and ")}.` : null}>
            <Input id="pw-new" type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} required />
          </Field>
          <Button type="submit" loading={password.isPending} disabled={!current || !next || problems.length > 0}>
            Change password
          </Button>
        </form>
      </Card>
      <DeleteAccountCard />
    </div>
  );
}

function DeleteAccountCard() {
  const { logout } = useAuth();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const [password, setPassword] = useState("");
  const remove = useMutation({
    mutationFn: () => api("/api/auth/delete-account", { body: { password } }),
    onSuccess: async () => {
      setOpen(false);
      await logout();
      toast.success("Your account was deleted");
      navigate("/");
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  return (
    <Card className="border-danger/40 p-5 lg:col-span-2">
      <h2 className="font-semibold">Delete account</h2>
      <p className="mt-1 text-sm text-muted-foreground">
        Removes your account and memberships. Workspaces where you are the only owner are deleted with all their documents and exports.
      </p>
      <Button variant="destructive" className="mt-4" onClick={() => setOpen(true)}>
        Delete my account
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent title="Delete your account?" description="This cannot be undone. Enter your password to confirm.">
          <form
            className="space-y-4"
            onSubmit={(e) => {
              e.preventDefault();
              remove.mutate();
            }}
          >
            <Field label="Password" htmlFor="delete-password">
              <Input id="delete-password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
            </Field>
            <Button type="submit" variant="destructive" loading={remove.isPending} disabled={!password}>
              Delete account permanently
            </Button>
          </form>
        </DialogContent>
      </Dialog>
    </Card>
  );
}

export default function Settings() {
  useDocumentTitle("Settings");
  const { can } = useWorkspace();
  const [params, setParams] = useSearchParams();
  const tab = params.get("tab") ?? "workspace";
  return (
    <>
      <PageHeader title="Settings" />
      <Tabs value={tab} onValueChange={(t) => setParams({ tab: t }, { replace: true })}>
        <TabsList>
          <TabsTrigger value="workspace">Workspace</TabsTrigger>
          <TabsTrigger value="members">Members</TabsTrigger>
          {can("admin") && <TabsTrigger value="audit">Audit log</TabsTrigger>}
          <TabsTrigger value="profile">Profile & password</TabsTrigger>
        </TabsList>
        <TabsContent value="workspace">
          <WorkspaceTab />
        </TabsContent>
        <TabsContent value="members">
          <MembersTab />
        </TabsContent>
        {can("admin") && (
          <TabsContent value="audit">
            <AuditTab />
          </TabsContent>
        )}
        <TabsContent value="profile">
          <ProfileTab />
        </TabsContent>
      </Tabs>
      {!can("admin") && tab === "audit" && <Alert tone="info">Only admins can see the audit log.</Alert>}
    </>
  );
}
