import { useMutation } from "@tanstack/react-query";
import {
  Check,
  ChevronsUpDown,
  Download,
  FileSearch,
  LayoutDashboard,
  LogOut,
  Menu,
  Monitor,
  Moon,
  Plus,
  Settings,
  ShieldCheck,
  Sun,
  X,
} from "lucide-react";
import { type FormEvent, useState } from "react";
import { Link, NavLink, Outlet, useNavigate } from "react-router";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/overlay";
import { Badge, Field, Input } from "@/components/ui/primitives";
import { api, errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { setTheme, storedTheme, type Theme } from "@/lib/theme";
import type { Workspace } from "@/lib/types";
import { cn } from "@/lib/utils";

const NAV = [
  { section: "Documents", items: [
    { to: "/app", label: "Dashboard", icon: LayoutDashboard, end: true },
    { to: "/app/documents", label: "Document library", icon: FileSearch },
    { to: "/app/exports", label: "Export history", icon: Download },
  ] },
  { section: "Workspace", items: [
    { to: "/app/privacy", label: "Privacy settings", icon: ShieldCheck },
  ] },
];

export function Logo({ className }: { className?: string }) {
  return (
    <span className={cn("inline-flex items-center gap-2 font-semibold text-foreground", className)}>
      <img src="/favicon.svg" alt="" className="size-7" />
      PrivacyLens AI
    </span>
  );
}

export function CreateWorkspaceDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const { reload, selectWorkspace } = useAuth();
  const navigate = useNavigate();
  const [name, setName] = useState("");
  const create = useMutation({
    mutationFn: () => api<Workspace>("/api/workspaces", { body: { name } }),
    onSuccess: async (ws) => {
      await reload();
      selectWorkspace(ws.id);
      onOpenChange(false);
      setName("");
      toast.success(`Workspace “${ws.name}” created`);
      navigate("/app");
    },
    onError: (e) => toast.error(errorMessage(e)),
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    create.mutate();
  };
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent title="Create workspace" description="Each workspace keeps its documents, findings, exports, privacy settings and members completely separate.">
        <form onSubmit={submit} className="space-y-4">
          <Field label="Name" htmlFor="ws-name">
            <Input id="ws-name" value={name} onChange={(e) => setName(e.target.value)} required maxLength={120} autoFocus />
          </Field>
          <div className="flex justify-end">
            <Button type="submit" loading={create.isPending} disabled={!name.trim()}>
              Create workspace
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function WorkspaceSwitcher() {
  const { workspaces, workspace, selectWorkspace } = useAuth();
  const navigate = useNavigate();
  const [creating, setCreating] = useState(false);
  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <button
            className="flex w-full items-center gap-2 rounded-lg border border-border bg-card px-3 py-2 text-left text-sm hover:bg-muted"
            aria-label="Switch workspace"
          >
            <span className="flex size-6 shrink-0 items-center justify-center rounded bg-accent/10 text-xs font-semibold text-accent">
              {(workspace?.name ?? "?").slice(0, 1).toUpperCase()}
            </span>
            <span className="min-w-0 flex-1">
              <span className="block truncate font-medium text-foreground">{workspace?.name ?? "No workspace"}</span>
              {workspace && <span className="block text-xs capitalize text-muted-foreground">{workspace.role}</span>}
            </span>
            <ChevronsUpDown className="size-4 text-muted-foreground" />
          </button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="start" className="w-64">
          <DropdownMenuLabel>Workspaces</DropdownMenuLabel>
          {workspaces.map((w) => (
            <DropdownMenuItem
              key={w.id}
              onSelect={() => {
                selectWorkspace(w.id);
                navigate("/app");
              }}
            >
              <span className="min-w-0 flex-1 truncate">{w.name}</span>
              <Badge className="capitalize">{w.role}</Badge>
              {w.id === workspace?.id && <Check className="text-accent" />}
            </DropdownMenuItem>
          ))}
          <DropdownMenuSeparator />
          <DropdownMenuItem onSelect={() => setCreating(true)}>
            <Plus /> New workspace
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      <CreateWorkspaceDialog open={creating} onOpenChange={setCreating} />
    </>
  );
}

const THEMES: { value: Theme; label: string; icon: typeof Sun }[] = [
  { value: "light", label: "Light", icon: Sun },
  { value: "dark", label: "Dark", icon: Moon },
  { value: "system", label: "Same as system", icon: Monitor },
];

function UserMenu() {
  const [theme, setCurrent] = useState<Theme>(storedTheme);
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button className="flex w-full items-center gap-2 rounded-lg px-2 py-2 text-left text-sm hover:bg-muted" aria-label="Account menu">
          <span className="flex size-8 shrink-0 items-center justify-center rounded-full bg-muted text-sm font-semibold text-foreground/80">
            {(user?.full_name || user?.email || "?").slice(0, 1).toUpperCase()}
          </span>
          <span className="min-w-0 flex-1">
            <span className="block truncate font-medium text-foreground">{user?.full_name || "Account"}</span>
            <span className="block truncate text-xs text-muted-foreground">{user?.email}</span>
          </span>
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" side="top" className="w-56">
        <DropdownMenuItem onSelect={() => navigate("/app/settings?tab=profile")}>
          <Settings /> Profile & password
        </DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuLabel>Appearance</DropdownMenuLabel>
        {THEMES.map(({ value, label, icon: Icon }) => (
          <DropdownMenuItem
            key={value}
            onSelect={() => {
              setTheme(value);
              setCurrent(value);
            }}
          >
            <Icon /> <span className="flex-1">{label}</span>
            {theme === value && <Check aria-label="selected" />}
          </DropdownMenuItem>
        ))}
        <DropdownMenuSeparator />
        <DropdownMenuItem
          onSelect={async () => {
            await logout();
            navigate("/login");
          }}
        >
          <LogOut /> Sign out
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

const linkClass = ({ isActive }: { isActive: boolean }) =>
  cn(
    "flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors",
    isActive ? "bg-accent/10 text-accent" : "text-foreground/80 hover:bg-muted hover:text-foreground",
  );

function Sidebar({ onNavigate }: { onNavigate?: () => void }) {
  return (
    <div className="flex h-full flex-col gap-4 p-4">
      <Link to="/app" onClick={onNavigate} className="px-1">
        <Logo />
      </Link>
      <WorkspaceSwitcher />
      <nav className="flex flex-1 flex-col gap-0.5 overflow-y-auto" aria-label="Main">
        {NAV.map((group) => (
          <div key={group.section} className="mb-2">
            <p className="px-3 pb-1 text-xs font-medium uppercase tracking-wide text-muted-foreground">{group.section}</p>
            {group.items.map(({ to, label, icon: Icon, end }) => (
              <NavLink key={to} to={to} end={end} onClick={onNavigate} className={linkClass}>
                <Icon className="size-4" aria-hidden /> {label}
              </NavLink>
            ))}
          </div>
        ))}
        <div className="mt-auto border-t border-border pt-3">
          <NavLink to="/app/settings" onClick={onNavigate} className={linkClass}>
            <Settings className="size-4" aria-hidden /> Settings
          </NavLink>
        </div>
      </nav>
      <UserMenu />
    </div>
  );
}

function NoWorkspace() {
  const [open, setOpen] = useState(false);
  return (
    <div className="mx-auto max-w-md py-24 text-center">
      <h1 className="text-xl font-semibold text-foreground">You are not a member of any workspace</h1>
      <p className="mt-2 text-sm text-muted-foreground">Create a workspace to start, or ask an admin to add you.</p>
      <Button className="mt-6" onClick={() => setOpen(true)}>
        <Plus /> Create workspace
      </Button>
      <CreateWorkspaceDialog open={open} onOpenChange={setOpen} />
    </div>
  );
}

export default function AppShell() {
  const { workspace } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);
  return (
    <div className="min-h-screen bg-background">
      <aside className="fixed inset-y-0 left-0 z-30 hidden w-60 border-r border-border bg-card lg:block">{workspace && <Sidebar />}</aside>
      {mobileOpen && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <button className="absolute inset-0 bg-black/50" aria-label="Close menu" onClick={() => setMobileOpen(false)} />
          <aside className="absolute inset-y-0 left-0 w-72 bg-card shadow-xl">
            <button
              className="absolute right-3 top-4 rounded-md p-1 text-muted-foreground hover:bg-muted"
              onClick={() => setMobileOpen(false)}
              aria-label="Close menu"
            >
              <X className="size-5" />
            </button>
            {workspace && <Sidebar onNavigate={() => setMobileOpen(false)} />}
          </aside>
        </div>
      )}
      <div className="lg:pl-60">
        <header className="sticky top-0 z-20 flex h-14 items-center gap-3 border-b border-border bg-card/90 px-4 backdrop-blur lg:hidden">
          <Button variant="ghost" size="icon" onClick={() => setMobileOpen(true)} aria-label="Open menu">
            <Menu />
          </Button>
          <Logo />
        </header>
        <main className="mx-auto w-full max-w-[90rem] px-4 py-6 sm:px-6 lg:px-8">{workspace ? <Outlet key={workspace.id} /> : <NoWorkspace />}</main>
      </div>
    </div>
  );
}
