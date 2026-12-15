import { useQueryClient } from "@tanstack/react-query";
import { createContext, type ReactNode, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { api, refreshSession, setAccessToken, setSessionExpiredHandler } from "./api";
import type { User, Workspace } from "./types";

interface AuthState {
  status: "loading" | "authenticated" | "anonymous";
  user: User | null;
  workspaces: Workspace[];
  workspace: Workspace | null;
  selectWorkspace: (id: string) => void;
  login: (email: string, password: string) => Promise<void>;
  register: (email: string, password: string, fullName: string, workspaceName?: string) => Promise<void>;
  logout: () => Promise<void>;
  reload: () => Promise<void>;
}

const AuthContext = createContext<AuthState | null>(null);
const WS_KEY = "pl.workspace";

function storedWorkspace(): string | null {
  try {
    return localStorage.getItem(WS_KEY);
  } catch {
    return null;
  }
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<AuthState["status"]>("loading");
  const [user, setUser] = useState<User | null>(null);
  const [workspaces, setWorkspaces] = useState<Workspace[]>([]);
  const [workspaceId, setWorkspaceId] = useState<string | null>(storedWorkspace());

  const loadMe = useCallback(async () => {
    const me = await api<{ user: User; workspaces: Workspace[] }>("/api/auth/me");
    setUser(me.user);
    setWorkspaces(me.workspaces);
    setWorkspaceId((current) => {
      const ids = me.workspaces.map((w) => w.id);
      if (current && ids.includes(current)) return current;
      if (me.user.last_workspace_id && ids.includes(me.user.last_workspace_id)) return me.user.last_workspace_id;
      return ids[0] ?? null;
    });
    setStatus("authenticated");
  }, []);

  const clear = useCallback(() => {
    setAccessToken(null);
    setUser(null);
    setWorkspaces([]);
    setStatus("anonymous");
    queryClient.clear();
  }, [queryClient]);

  useEffect(() => {
    setSessionExpiredHandler(clear);
    (async () => {
      if (await refreshSession()) {
        try {
          await loadMe();
          return;
        } catch {
          /* fall through */
        }
      }
      setStatus("anonymous");
    })();
    return () => setSessionExpiredHandler(null);
  }, [clear, loadMe]);

  useEffect(() => {
    try {
      if (workspaceId) localStorage.setItem(WS_KEY, workspaceId);
    } catch {
      /* storage unavailable */
    }
  }, [workspaceId]);

  const login = useCallback(
    async (email: string, password: string) => {
      const data = await api<{ access_token: string }>("/api/auth/login", { body: { email, password }, auth: false });
      setAccessToken(data.access_token);
      await loadMe();
    },
    [loadMe],
  );

  const register = useCallback(
    async (email: string, password: string, fullName: string, workspaceName?: string) => {
      const data = await api<{ access_token: string }>("/api/auth/register", {
        body: { email, password, full_name: fullName, workspace_name: workspaceName || null },
        auth: false,
      });
      setAccessToken(data.access_token);
      await loadMe();
    },
    [loadMe],
  );

  const logout = useCallback(async () => {
    try {
      await api("/api/auth/logout", { method: "POST", auth: false });
    } catch {
      /* the session may already be gone; clear local state regardless */
    } finally {
      clear();
    }
  }, [clear]);

  const selectWorkspace = useCallback(
    (id: string) => {
      setWorkspaceId(id);
      queryClient.removeQueries({ predicate: (q) => q.queryKey[0] === "ws" });
    },
    [queryClient],
  );

  const value = useMemo<AuthState>(
    () => ({
      status,
      user,
      workspaces,
      workspace: workspaces.find((w) => w.id === workspaceId) ?? null,
      selectWorkspace,
      login,
      register,
      logout,
      reload: loadMe,
    }),
    [status, user, workspaces, workspaceId, selectWorkspace, login, register, logout, loadMe],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}

const RANK = { viewer: 0, member: 1, admin: 2, owner: 3 } as const;

/** Current workspace plus helpers for building workspace-scoped API paths and role checks. */
export function useWorkspace() {
  const { workspace } = useAuth();
  if (!workspace) throw new Error("No workspace selected");
  const base = `/api/workspaces/${workspace.id}`;
  return {
    workspace,
    id: workspace.id,
    path: (p: string) => `${base}${p}`,
    can: (role: keyof typeof RANK) => RANK[workspace.role] >= RANK[role],
  };
}
