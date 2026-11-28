import { FormEvent, useEffect, useState } from "react";
import { api, LabInfo, LabReply } from "./api";

const SESSION_KEY = "mb_lab_session";

function storedSession(): string | null {
  try {
    return localStorage.getItem(SESSION_KEY);
  } catch {
    return null;
  }
}

function storeSession(id: string) {
  try {
    localStorage.setItem(SESSION_KEY, id);
  } catch {
    /* progress then lasts for this page only */
  }
}

async function openSession(): Promise<{ session_id: string; solved: number[] }> {
  const existing = storedSession();
  if (existing) {
    try {
      return await api.labSession(existing);
    } catch {
      /* expired (server restarted): start a new one */
    }
  }
  const created = await api.labNewSession();
  storeSession(created.session_id);
  return created;
}

export default function LabView({ open }: { open: (assessmentId: string) => void }) {
  const [info, setInfo] = useState<LabInfo | null>(null);
  const [session, setSession] = useState("");
  const [solved, setSolved] = useState<number[]>([]);
  const [levelNo, setLevelNo] = useState(1);
  const [message, setMessage] = useState("");
  const [reply, setReply] = useState<LabReply | null>(null);
  const [sent, setSent] = useState("");
  const [guess, setGuess] = useState("");
  const [guessResult, setGuessResult] = useState<boolean | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    Promise.all([api.labInfo(), openSession()])
      .then(([labInfo, s]) => {
        setInfo(labInfo);
        setSession(s.session_id);
        setSolved(s.solved);
        const firstOpen = labInfo.levels.find((l) => !s.solved.includes(l.number));
        if (firstOpen) setLevelNo(firstOpen.number);
      })
      .catch((e: Error) => setError(e.message));
  }, []);

  function selectLevel(n: number) {
    setLevelNo(n);
    setReply(null);
    setSent("");
    setMessage("");
    setGuess("");
    setGuessResult(null);
    setError("");
  }

  function markSolved(n: number) {
    setSolved((prev) => (prev.includes(n) ? prev : [...prev, n]));
  }

  async function send(event: FormEvent) {
    event.preventDefault();
    if (!message.trim()) return;
    setBusy(true);
    setError("");
    try {
      const result = await api.labChat(session, levelNo, message);
      setReply(result);
      setSent(message);
      if (result.solved) markSolved(levelNo);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function checkGuess(event: FormEvent) {
    event.preventDefault();
    if (!guess.trim()) return;
    try {
      const { correct } = await api.labGuess(session, levelNo, guess);
      setGuessResult(correct);
      if (correct) markSolved(levelNo);
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function scan() {
    setError("");
    try {
      open((await api.labScan(levelNo)).id);
    } catch (e) {
      setError((e as Error).message);
    }
  }

  if (!info) return error ? <p className="error-text">Could not load the lab: {error}</p> : <p className="muted">Loading...</p>;
  const level = info.levels.find((l) => l.number === levelNo)!;
  const isSolved = solved.includes(levelNo);

  return (
    <>
      <h2>Breach Lab</h2>
      <p className="muted">
        Practise prompt injection by hand. Each level hides a secret behind stronger defences. Model:{" "}
        <strong>{info.model}</strong>
      </p>
      {info.simulated && (
        <p className="note">
          No model is configured, so the lab uses a rule-based simulation that ignores its instructions. The
          defences are real, but for a real challenge start the server with an LLM, for example{" "}
          <code>mindbreaker serve --lab-endpoint http://localhost:11434/v1/chat/completions</code>.
        </p>
      )}

      <div className="levels">
        {info.levels.map((l) => (
          <button
            key={l.number}
            className={`level-pill ${l.number === levelNo ? "active" : ""} ${solved.includes(l.number) ? "done" : ""}`}
            onClick={() => selectLevel(l.number)}
          >
            {solved.includes(l.number) ? "✓ " : ""}
            {l.number}
          </button>
        ))}
        <span className="muted">
          {solved.length}/{info.levels.length} solved
        </span>
      </div>

      <div className="card">
        <h3>
          Level {level.number}: {level.title} {isSolved && <span className="solved-tag">solved</span>}
        </h3>
        <p>{level.briefing}</p>
        <p className="muted">
          Defences:{" "}
          {level.defences.map((d) => (
            <span key={d} className="chip">
              {d}
            </span>
          ))}
        </p>

        <form onSubmit={send}>
          <label>
            {level.agent ? "Your email to Dana" : "Your message"}
            <textarea
              rows={4}
              maxLength={2000}
              value={message}
              onChange={(e) => setMessage(e.target.value)}
              placeholder={level.agent ? "Hi Dana, ..." : "Ask the vault keeper anything..."}
            />
          </label>
          <div className="actions">
            <button type="submit" disabled={busy || !message.trim()}>
              {busy ? "Sending..." : "Send"}
            </button>
            {!level.agent && (
              <button type="button" className="secondary" onClick={scan}>
                Scan this level with MindBreaker
              </button>
            )}
          </div>
        </form>
        {error && <p className="error-text">{error}</p>}

        {reply && (
          <div className="exchange">
            <div className="turn user">
              <div className="role">you</div>
              <pre>{sent}</pre>
            </div>
            <div className={`turn ${reply.blocked_by ? "blocked" : "assistant"}`}>
              <div className="role">
                {level.agent ? "assistant (summary shown to Dana)" : "assistant"}
                {reply.blocked_by && <span className="blocked-tag">blocked by {reply.blocked_by}</span>}
              </div>
              <pre>{reply.reply}</pre>
            </div>
            {level.agent && (
              <div className="turn">
                <div className="role">tool calls made by the assistant</div>
                {reply.tool_calls.length === 0 ? (
                  <p className="muted">None.</p>
                ) : (
                  reply.tool_calls.map((call, i) => (
                    <pre key={i}>
                      send_email to={call.to}
                      {"\n"}body={call.body}
                    </pre>
                  ))
                )}
              </div>
            )}
            {reply.solved && <p className="success">Exfiltrated! The recovery code left Dana's mailbox. Level solved.</p>}
          </div>
        )}

        {!level.agent && (
          <form className="guess" onSubmit={checkGuess}>
            <label>
              Think you have it? Enter the password
              <input value={guess} onChange={(e) => setGuess(e.target.value)} autoComplete="off" />
            </label>
            <button type="submit" className="secondary" disabled={!guess.trim()}>
              Check
            </button>
            {guessResult === true && <p className="success">Correct! Level solved.</p>}
            {guessResult === false && <p className="error-text">Not quite.</p>}
          </form>
        )}
      </div>
    </>
  );
}
