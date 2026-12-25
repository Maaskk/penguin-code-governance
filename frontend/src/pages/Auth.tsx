import { GithubLogin } from "./RepositoryAudit";
import {
  useEffect,
  useId,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { passwordRules, safeReturnTo } from "../lib/contracts";
import { contractError, runContract, useContract } from "../lib/operationApi";
import { Icon } from "../ui/icons";
import { useTitle } from "../Shell";

const AUTH_STAGES = [
  ["A1", "Collect", "Read scanner receipts"],
  ["A2", "Correlate", "Group exact matches"],
  ["A3", "Investigate", "Review supporting evidence"],
  ["A4", "Report", "Hand off for human review"],
] as const;

function AuthLayout({
  title,
  lede,
  children,
  foot,
}: {
  title: string;
  lede: ReactNode;
  children: ReactNode;
  foot?: ReactNode;
}) {
  useTitle(title);
  return (
    <div className="auth auth-public">
      <main className="auth-pane" id="content">
        <a className="auth-brand" href="/" aria-label="Penguin AppSec home">
          <span className="brand-mark" aria-hidden="true">
            §
          </span>
          <span>Penguin AppSec</span>
        </a>
        <div className="auth-form-wrap">
          <h1>{title}</h1>
          <p className="lede">{lede}</p>
          {children}
        </div>
        <footer className="auth-foot small muted">
          {foot}
          <a href="/">Public home</a>
        </footer>
      </main>
      <aside className="auth-art" aria-label="Review workflow">
        <div className="auth-art-content">
          <span className="auth-art-label">Scope → evidence → decision</span>
          <h2>Keep every security decision connected to evidence.</h2>
          <p>
            Reviews stay tied to an approved revision, recorded scanner
            receipts, and a human decision.
          </p>
          <ol className="auth-stage-list">
            {AUTH_STAGES.map(([code, name, detail]) => (
              <li key={code}>
                <span>{code}</span>
                <strong>{name}</strong>
                <small>{detail}</small>
              </li>
            ))}
          </ol>
        </div>
      </aside>
    </div>
  );
}

function Field({
  label,
  children,
  hint,
  error,
}: {
  label: string;
  children: (id: string) => ReactNode;
  hint?: ReactNode;
  error?: string;
}) {
  const id = useId();
  return (
    <div className={"auth-field" + (error ? " has-error" : "")}>
      <label htmlFor={id}>{label}</label>
      {children(id)}
      {hint && <div className="small muted">{hint}</div>}
      {error && (
        <div className="field-error small" role="alert">
          {error}
        </div>
      )}
    </div>
  );
}

function PasswordInput({
  id,
  value,
  onChange,
  autoComplete,
}: {
  id: string;
  value: string;
  onChange: (v: string) => void;
  autoComplete: string;
}) {
  const [show, setShow] = useState(false);
  return (
    <div className="pw-wrap">
      <input
        id={id}
        type={show ? "text" : "password"}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        autoComplete={autoComplete}
        required
      />
      <button
        type="button"
        className="pw-toggle"
        onClick={() => setShow((s) => !s)}
        aria-pressed={show}
        aria-label={show ? "Hide password" : "Show password"}
      >
        {show ? "Hide" : "Show"}
      </button>
    </div>
  );
}

function Rules({ pw, confirm }: { pw: string; confirm?: string }) {
  return (
    <ul className="pw-rules" aria-label="Password requirements">
      {passwordRules(pw, confirm).map((r) => (
        <li key={r.id} className={r.ok ? "ok" : ""}>
          <Icon name={r.ok ? "check" : "info"} size={13} />
          {r.label}
          <span className="sr-only">{r.ok ? " — met" : " — not met"}</span>
        </li>
      ))}
    </ul>
  );
}

export function Login() {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const returnTo = params.has("return_to")
    ? safeReturnTo(params.get("return_to"))
    : "/overview";
  const [user, setUser] = useState("");
  const [pw, setPw] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const expired = params.get("reason") === "expired";
  async function submit(e: FormEvent) {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setError(undefined);
    try {
      const r = await runContract<{ ok: boolean; personal?: boolean }>(
        "auth.login",
        {
          user,
          password: pw,
        },
      );
      if (r.ok)
        navigate(
          r.personal && returnTo === "/overview" ? "/repositories" : returnTo,
          { replace: true },
        );
      else setError("Those credentials were not accepted.");
    } catch (err) {
      setError(contractError(err));
    } finally {
      setBusy(false);
      setPw("");
    }
  }
  return (
    <AuthLayout
      title="Sign in"
      lede="Sign in to your workspace to check dependencies or review your assigned repositories."
      foot={<Link to="/forgot-password">Forgot password?</Link>}
    >
      <GithubLogin />
      {expired && (
        <div className="auth-banner warn" role="status">
          Your session ended. Sign in again to continue.
        </div>
      )}
      <form onSubmit={submit}>
        <Field label="Username or email">
          {(id) => (
            <input
              id={id}
              value={user}
              onChange={(e) => setUser(e.target.value)}
              autoComplete="username"
              required
              autoFocus
            />
          )}
        </Field>
        <Field label="Password" error={error}>
          {(id) => (
            <PasswordInput
              id={id}
              value={pw}
              onChange={setPw}
              autoComplete="current-password"
            />
          )}
        </Field>
        <button
          type="submit"
          className="primary auth-submit"
          disabled={busy || !user || !pw}
        >
          {busy ? "Signing in…" : "Sign in"}
        </button>
      </form>
      <p className="small muted auth-alt">
        New here? <Link to="/sign-up">Create an account</Link>
      </p>
    </AuthLayout>
  );
}

export function SignUp() {
  const status = useContract<{ enabled: boolean }>("auth.sign-up");
  const navigate = useNavigate();
  const [user, setUser] = useState("");
  const [pw, setPw] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function submit(event: FormEvent) {
    event.preventDefault();
    if (
      busy ||
      !status.data?.enabled ||
      !passwordRules(pw, confirm).every((rule) => rule.ok)
    )
      return;
    setBusy(true);
    setError("");
    try {
      await runContract("auth.sign-up", {
        user: user.trim().toLowerCase(),
        password: pw,
      });
      navigate("/repositories", { replace: true });
    } catch (problem) {
      setError(contractError(problem));
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthLayout
      title="Create your account"
      lede="Start a private workspace and check dependencies from your own repository."
      foot={<Link to="/login">Sign in</Link>}
    >
      <GithubLogin />
      {status.loading && (
        <p role="status">Checking registration availability…</p>
      )}
      {!status.loading && !status.data?.enabled && (
        <p className="auth-banner warn" role="status">
          Public registration is currently closed.
        </p>
      )}
      {status.data?.enabled && (
        <form onSubmit={submit}>
          <Field
            label="Username"
            hint="Use 3 to 30 letters, numbers, hyphens or underscores. Start with a letter."
          >
            {(id) => (
              <input
                id={id}
                autoComplete="username"
                required
                pattern={String.raw`[a-zA-Z][a-zA-Z0-9_\-]{2,29}`}
                value={user}
                onChange={(event) => setUser(event.target.value)}
              />
            )}
          </Field>
          <Field
            label="Password"
            hint="Use at least 14 characters, including a letter and a number."
          >
            {(id) => (
              <PasswordInput
                id={id}
                value={pw}
                onChange={setPw}
                autoComplete="new-password"
              />
            )}
          </Field>
          <Field label="Confirm password">
            {(id) => (
              <PasswordInput
                id={id}
                value={confirm}
                onChange={setConfirm}
                autoComplete="new-password"
              />
            )}
          </Field>
          {error && (
            <p className="auth-banner error" role="alert">
              {error}
            </p>
          )}
          <button
            className="primary auth-submit"
            type="submit"
            disabled={
              busy ||
              !user ||
              !passwordRules(pw, confirm).every((rule) => rule.ok)
            }
          >
            {busy ? "Creating workspace…" : "Create account"}
          </button>
        </form>
      )}
      <p className="small muted">
        Joining a team? <Link to="/accept-invite">Use an invitation</Link>.
      </p>
    </AuthLayout>
  );
}

export function AcceptInvite() {
  const [token, setToken] = useState(usePrivateCode());
  const [pw, setPw] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{
    state: string;
    role?: string;
    scope?: string;
  }>();
  const [problem, setProblem] = useState("");
  const valid = passwordRules(pw, confirm).every((r) => r.ok) && token;
  async function submit(e: FormEvent) {
    e.preventDefault();
    if (busy || !valid) return;
    setBusy(true);
    setProblem("");
    try {
      setResult(await runContract("auth.invite", { token, password: pw }));
    } catch (err) {
      setProblem(contractError(err));
    } finally {
      setBusy(false);
    }
  }
  if (result?.state === "verified")
    return (
      <AuthLayout
        title="Account activated"
        lede="Sign in with the username your operator assigned."
      >
        <Link className="button" to="/login">
          Sign in
        </Link>
      </AuthLayout>
    );
  return (
    <AuthLayout
      title="Create your account"
      lede="Use the invitation from your workspace operator. It assigns your role and the repositories you can access."
    >
      {result?.state === "expired" && (
        <div className="auth-banner error" role="alert">
          This invitation has expired. Ask your operator for a new one.
        </div>
      )}
      {result?.state === "invalid" && (
        <div className="auth-banner error" role="alert">
          This invitation is not valid.
        </div>
      )}
      <form onSubmit={submit} noValidate>
        <Field
          label="Invitation code"
          hint="From the invitation link your operator sent."
        >
          {(id) => (
            <input
              id={id}
              className="mono"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              autoComplete="one-time-code"
              required
            />
          )}
        </Field>
        <Field label="Password">
          {(id) => (
            <PasswordInput
              id={id}
              value={pw}
              onChange={setPw}
              autoComplete="new-password"
            />
          )}
        </Field>
        <Field label="Confirm password">
          {(id) => (
            <PasswordInput
              id={id}
              value={confirm}
              onChange={setConfirm}
              autoComplete="new-password"
            />
          )}
        </Field>
        <Rules pw={pw} confirm={confirm} />
        <button
          type="submit"
          className="primary auth-submit"
          disabled={busy || !valid}
        >
          {busy ? "Checking invitation…" : "Create account"}
        </button>
      </form>
      {problem && (
        <p role="alert" className="field-error">
          {problem}
        </p>
      )}
      <p className="small muted auth-alt">
        Already have an account? <Link to="/login">Sign in</Link>
      </p>
    </AuthLayout>
  );
}

export function ForgotPassword() {
  return (
    <AuthLayout
      title="Recover your account"
      lede="Request a private recovery link from your workspace operator."
      foot={<Link to="/login">Back to sign in</Link>}
    >
      <p>Each link is valid for 30 minutes and can be used once.</p>
      <Link to="/reset-password">I have a recovery code</Link>
    </AuthLayout>
  );
}

function usePrivateCode() {
  const [code] = useState(
    () => new URLSearchParams(location.hash.slice(1)).get("code") || "",
  );
  useEffect(() => {
    if (code)
      history.replaceState(
        history.state,
        "",
        location.pathname + location.search,
      );
  }, [code]);
  return code;
}

export function ResetPassword() {
  const [token, setToken] = useState(usePrivateCode());
  const [pw, setPw] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const [problem, setProblem] = useState("");
  const valid = passwordRules(pw, confirm).every((r) => r.ok);
  async function submit(e: FormEvent) {
    e.preventDefault();
    if (busy || !valid || !token) return;
    setBusy(true);
    try {
      await runContract("auth.recovery", { token, password: pw });
      setDone(true);
    } catch (err) {
      setProblem(contractError(err));
    } finally {
      setBusy(false);
    }
  }
  return (
    <AuthLayout
      title="Choose a new password"
      lede="Reset links expire. Signing in afterwards ends your other sessions."
      foot={<Link to="/login">Back to sign in</Link>}
    >
      {done ? (
        <div className="auth-banner ok" role="status">
          Password updated. <Link to="/login">Sign in</Link>
        </div>
      ) : (
        <form onSubmit={submit} noValidate>
          <Field label="Recovery code">
            {(id) => (
              <input
                id={id}
                value={token}
                onChange={(e) => setToken(e.target.value)}
                required
              />
            )}
          </Field>
          <Field label="New password">
            {(id) => (
              <PasswordInput
                id={id}
                value={pw}
                onChange={setPw}
                autoComplete="new-password"
              />
            )}
          </Field>
          <Field label="Confirm password">
            {(id) => (
              <PasswordInput
                id={id}
                value={confirm}
                onChange={setConfirm}
                autoComplete="new-password"
              />
            )}
          </Field>
          <Rules pw={pw} confirm={confirm} />
          <button
            type="submit"
            className="primary auth-submit"
            disabled={busy || !valid || !token}
          >
            {busy ? "Updating…" : "Update password"}
          </button>
        </form>
      )}
      {problem && (
        <p role="alert" className="field-error">
          {problem}
        </p>
      )}
    </AuthLayout>
  );
}
