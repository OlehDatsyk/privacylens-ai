import { Link } from "react-router";
import { Button } from "@/components/ui/button";
import { useDocumentTitle } from "@/lib/hooks";

export default function NotFoundPage({ inApp = false }: { inApp?: boolean }) {
  useDocumentTitle("Not found");
  return (
    <div className={inApp ? "py-24 text-center" : "flex min-h-screen flex-col items-center justify-center px-4 text-center"}>
      <p className="text-sm font-semibold text-accent">404</p>
      <h1 className="mt-2 text-2xl font-semibold text-foreground">Page not found</h1>
      <p className="mt-2 text-sm text-muted-foreground">The page does not exist, or you no longer have access to it.</p>
      <Button className="mt-6" asChild>
        <Link to={inApp ? "/app" : "/"}>{inApp ? "Back to dashboard" : "Back to home"}</Link>
      </Button>
    </div>
  );
}
