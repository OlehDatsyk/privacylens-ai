import { type FormEvent, type ReactNode, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { toast } from "sonner";
import { Logo } from "@/components/AppShell";
import { Button } from "@/components/ui/button";
import { Alert, Card, Field, Input } from "@/components/ui/primitives";
import { errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { useDocumentTitle, usePublicConfig } from "@/lib/hooks";

export function passwordProblems(password: string): string[] {
  const problems: string[] = [];
  if (password.length < 10) problems.push("at least 10 characters");
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((re) => re.test(password)).length;
  if (classes < 3) problems.push("3 of: lowercase, uppercase, digit, symbol");
  return problems;
}

/** Only allow in-app redirects to prevent open redirects via ?next=. */
export function safeNext(next: string | null): string {
  if (next && next.startsWith("/app") && !next.startsWith("//")) return next;
  return "/app";
}

function AuthLayout({ title, subtitle, children, footer }: { title: string; subtitle?: ReactNode; children: ReactNode; footer?: ReactNode }) {
  useDocumentTitle(title);
  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-background px-4 py-12">
      <Link to="/" className="mb-6">
        <Logo />
      </Link>
      <Card className="w-full max-w-sm p-6">
        <h1 className="text-xl font-semibold text-foreground">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-muted-foreground">{subtitle}</p>}
        <div className="mt-6">{children}</div>
      </Card>
      {footer && <div className="mt-4 text-sm text-foreground/80">{footer}</div>}
    </div>
  );
}

export function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const config = usePublicConfig();

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      await login(email.trim(), password);
      navigate(safeNext(params.get("next")), { replace: true });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <AuthLayout
      title="Sign in"
      subtitle="Welcome back."
      footer={
        config.data?.registration_enabled !== false && (
          <>
            No account?{" "}
            <Link className="font-medium text-accent hover:underline" to="/register">
              Create one
            </Link>
          </>
        )
      }
    >
      <form onSubmit={submit} className="space-y-4" noValidate>
        {error && <Alert tone="error">{error}</Alert>}
        <Field label="Email" htmlFor="email">
          <Input id="email" type="email" autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
        </Field>
        <Field label="Password" htmlFor="password">
          <Input
            id="password"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
          />
        </Field>
        <Button type="submit" className="w-full" loading={loading} disabled={!email || !password}>
          Sign in
        </Button>
      </form>
    </AuthLayout>
  );
}

export function RegisterPage() {
  const { register } = useAuth();
  const navigate = useNavigate();
  const config = usePublicConfig();
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [workspaceName, setWorkspaceName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const problems = passwordProblems(password);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (problems.length) return;
    setError(null);
    setLoading(true);
    try {
      await register(email.trim(), password, fullName.trim(), workspaceName.trim() || undefined);
      toast.success("Account created");
      navigate("/app", { replace: true });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  if (config.data && !config.data.registration_enabled) {
    return (
      <AuthLayout title="Registration is closed" footer={<Link className="text-accent hover:underline" to="/login">Back to sign in</Link>}>
        <p className="text-sm text-foreground/80">New sign-ups are disabled on this server. Ask an administrator to invite you.</p>
      </AuthLayout>
    );
  }

  return (
    <AuthLayout
      title="Create your account"
      subtitle="You get your own workspace right away."
      footer={
        <>
          Already registered?{" "}
          <Link className="font-medium text-accent hover:underline" to="/login">
            Sign in
          </Link>
        </>
      }
    >
      <form onSubmit={submit} className="space-y-4" noValidate>
        {error && <Alert tone="error">{error}</Alert>}
        <Field label="Full name" htmlFor="full-name">
          <Input id="full-name" autoComplete="name" value={fullName} onChange={(e) => setFullName(e.target.value)} maxLength={200} />
        </Field>
        <Field label="Email" htmlFor="email">
          <Input id="email" type="email" autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
        </Field>
        <Field
          label="Password"
          htmlFor="password"
          hint="At least 10 characters with 3 of: lowercase, uppercase, digit, symbol."
          error={password && problems.length ? `Needs ${problems.join(" and ")}.` : null}
        >
          <Input
            id="password"
            type="password"
            autoComplete="new-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
          />
        </Field>
        <Field label="Workspace name (optional)" htmlFor="workspace">
          <Input id="workspace" value={workspaceName} onChange={(e) => setWorkspaceName(e.target.value)} maxLength={120} placeholder="My workspace" />
        </Field>
        <Button type="submit" className="w-full" loading={loading} disabled={!email || problems.length > 0}>
          Create account
        </Button>
      </form>
    </AuthLayout>
  );
}
