import { CheckCircle2, EyeOff, FileSearch, FileText, Lock, ShieldCheck, UserCheck } from "lucide-react";
import { Link } from "react-router";
import { Logo } from "@/components/AppShell";
import { NoGuaranteeNote } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/primitives";
import { useAuth } from "@/lib/auth";
import { useDocumentTitle, useMeta } from "@/lib/hooks";

const STEPS = [
  { icon: FileSearch, title: "Scan", text: "Upload a PDF, Word, Excel, CSV or text file. Names, contact details, IDs, financial data and secrets are detected on the server." },
  { icon: UserCheck, title: "Review", text: "Confirm, reject, edit or add findings. Nothing is removed until a person confirms it." },
  { icon: EyeOff, title: "Redact", text: "Confirmed text is removed from the file itself, not covered with a box, together with metadata, comments and hidden content." },
  { icon: ShieldCheck, title: "Verify", text: "Every export is re-opened and searched for the redacted values. If anything is still recoverable, the file is discarded." },
];

export default function Landing() {
  useDocumentTitle(undefined);
  const { status } = useAuth();
  const meta = useMeta();
  return (
    <div className="min-h-screen bg-background">
      <header className="mx-auto flex max-w-6xl items-center justify-between px-6 py-5">
        <Logo />
        <nav className="flex gap-2">
          {status === "authenticated" ? (
            <Button asChild>
              <Link to="/app">Open app</Link>
            </Button>
          ) : (
            <>
              <Button variant="ghost" asChild>
                <Link to="/login">Sign in</Link>
              </Button>
              <Button asChild>
                <Link to="/register">Create account</Link>
              </Button>
            </>
          )}
        </nav>
      </header>
      <main className="mx-auto max-w-6xl px-6 pb-20">
        <section className="py-14 text-center sm:py-20">
          <p className="text-sm font-medium text-accent">Personal data and secrets, found before you share</p>
          <h1 className="mx-auto mt-3 max-w-3xl text-4xl font-semibold tracking-tight text-foreground sm:text-5xl">
            Find, review and permanently redact sensitive information in your documents
          </h1>
          <p className="mx-auto mt-5 max-w-2xl text-lg text-muted-foreground">
            PrivacyLens scans PDF, DOCX, XLSX, CSV and TXT files for personal data, financial details and credentials, lets you decide what to remove, and produces a
            cleaned copy that is checked again before you can download it.
          </p>
          <div className="mt-8 flex justify-center gap-3">
            <Button size="lg" asChild>
              <Link to={status === "authenticated" ? "/app/documents" : "/register"}>Scan a document</Link>
            </Button>
            <Button size="lg" variant="outline" asChild>
              <a href="#privacy">How your data is handled</a>
            </Button>
          </div>
        </section>

        <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {STEPS.map(({ icon: Icon, title, text }) => (
            <Card key={title} className="p-5">
              <Icon className="size-6 text-accent" aria-hidden />
              <h2 className="mt-3 font-semibold text-foreground">{title}</h2>
              <p className="mt-1 text-sm text-muted-foreground">{text}</p>
            </Card>
          ))}
        </section>

        <section className="mt-16 grid gap-8 lg:grid-cols-2" id="privacy">
          <div>
            <h2 className="flex items-center gap-2 text-xl font-semibold text-foreground">
              <Lock className="size-5 text-accent" aria-hidden /> How your documents are handled
            </h2>
            <ul className="mt-4 space-y-2 text-sm text-foreground/85">
              {(meta.data?.privacy ?? []).map((fact) => (
                <li key={fact} className="flex gap-2">
                  <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-success" aria-hidden />
                  {fact}
                </li>
              ))}
            </ul>
            <p className="mt-4 text-xs text-muted-foreground">
              Encryption at rest protects stored files and database backups. It is not end-to-end encryption: the server decrypts documents to scan and redact them.
            </p>
          </div>
          <div>
            <h2 className="flex items-center gap-2 text-xl font-semibold text-foreground">
              <FileText className="size-5 text-accent" aria-hidden /> What it can and cannot do
            </h2>
            <ul className="mt-4 list-disc space-y-1.5 pl-5 text-sm text-muted-foreground">
              {(meta.data?.general_limitations ?? []).map((l) => (
                <li key={l}>{l}</li>
              ))}
            </ul>
            <NoGuaranteeNote className="mt-4" />
          </div>
        </section>
      </main>
      <footer className="border-t border-border py-6 text-center text-xs text-muted-foreground">PrivacyLens AI · open source (MIT)</footer>
    </div>
  );
}
