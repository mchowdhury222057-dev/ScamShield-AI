import { useEffect, useRef, useState, type FormEvent } from 'react';
import { createPortal } from 'react-dom';
import { Bot, ListChecks, Send, Sparkles, X } from 'lucide-react';
import { errorMessage } from '../api/client';
import { scanApi } from '../api/endpoints';
import type { AdvisorMessage, Scan } from '../api/types';
import { cn } from '../lib/format';
import { VERDICT_META } from '../lib/meta';
import { Button } from './ui/Button';

interface ChatEntry extends AdvisorMessage {
  actions?: string[];
  source?: 'playbook' | 'llm';
  error?: boolean;
}

const SUGGESTIONS = ['Is this message legit?', 'I already clicked the link', 'I shared my OTP — what now?', 'How do I report this?'];

export function AdvisorDrawer({ scan, open, onClose }: { scan: Scan; open: boolean; onClose: () => void }) {
  const [entries, setEntries] = useState<ChatEntry[]>([]);
  const [input, setInput] = useState('');
  const [sending, setSending] = useState(false);
  const listRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    if (!open) return;
    inputRef.current?.focus();
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  useEffect(() => {
    listRef.current?.scrollTo({ top: listRef.current.scrollHeight, behavior: 'smooth' });
  }, [entries, sending]);

  async function send(text: string) {
    const content = text.trim();
    if (!content || sending) return;
    const next: ChatEntry[] = [...entries, { role: 'user', content }];
    setEntries(next);
    setInput('');
    setSending(true);
    try {
      // Only the real conversation (no error placeholders), capped to the API's 20-message window
      const history = next.filter((e) => !e.error).map(({ role, content: c }) => ({ role, content: c })).slice(-20);
      const res = await scanApi.advisor(scan.id, history);
      setEntries((all) => [...all, { role: 'assistant', content: res.reply, actions: res.actions, source: res.source }]);
    } catch (err) {
      setEntries((all) => [...all, { role: 'assistant', content: errorMessage(err), error: true }]);
    } finally {
      setSending(false);
    }
  }

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    void send(input);
  }

  if (!open) return null;
  const meta = VERDICT_META[scan.verdict];

  return createPortal(
    <div className="fixed inset-0 z-50" role="dialog" aria-modal="true" aria-label="AI Risk Advisor">
      <div className="absolute inset-0 animate-fade-in bg-navy/30" onClick={onClose} />
      <aside className="absolute inset-y-0 right-0 flex w-full max-w-md animate-slide-in flex-col bg-white shadow-pop">
        <header className="flex items-center gap-3 bg-navy px-5 py-4 text-white">
          <span className="grid h-9 w-9 place-items-center rounded-lg bg-primary">
            <Bot className="h-5 w-5" aria-hidden />
          </span>
          <div className="min-w-0 flex-1">
            <h2 className="font-heading text-base font-semibold text-white">AI Risk Advisor</h2>
            <p className="truncate text-xs text-slate-300">
              Grounded in this scan · {meta.label} · <span className="font-mono">{scan.riskScore}/100</span>
            </p>
          </div>
          <button onClick={onClose} className="rounded-lg p-1.5 text-slate-300 hover:bg-white/10 hover:text-white" aria-label="Close advisor">
            <X className="h-5 w-5" />
          </button>
        </header>

        <div ref={listRef} className="flex-1 space-y-4 overflow-y-auto bg-canvas px-4 py-5" aria-live="polite">
          <div className="flex gap-2.5">
            <span className="mt-1 grid h-7 w-7 shrink-0 place-items-center rounded-full bg-primary-soft text-primary">
              <Sparkles className="h-4 w-4" aria-hidden />
            </span>
            <div className="rounded-2xl rounded-tl-sm bg-white px-4 py-3 text-sm text-navy-700 shadow-sm ring-1 ring-line">
              Hi! I can explain why this message was flagged and walk you through what to do — including if you already clicked, paid or shared a code.
              I never need your passwords or codes.
            </div>
          </div>

          {entries.map((e, i) =>
            e.role === 'user' ? (
              <div key={i} className="flex justify-end">
                <div className="max-w-[85%] whitespace-pre-wrap rounded-2xl rounded-tr-sm bg-primary px-4 py-2.5 text-sm text-white">{e.content}</div>
              </div>
            ) : (
              <div key={i} className="flex gap-2.5">
                <span className="mt-1 grid h-7 w-7 shrink-0 place-items-center rounded-full bg-primary-soft text-primary">
                  <Bot className="h-4 w-4" aria-hidden />
                </span>
                <div
                  className={cn(
                    'min-w-0 max-w-[88%] rounded-2xl rounded-tl-sm px-4 py-3 text-sm shadow-sm ring-1',
                    e.error ? 'bg-danger-soft text-danger-ink ring-danger-line' : 'bg-white text-navy-700 ring-line',
                  )}
                >
                  <p className="whitespace-pre-wrap leading-relaxed">{e.content}</p>
                  {e.actions && e.actions.length > 0 && e.source === 'llm' && (
                    <div className="mt-3 rounded-lg bg-slate-50 p-3 ring-1 ring-inset ring-line">
                      <p className="mb-1.5 flex items-center gap-1.5 text-xs font-semibold text-navy">
                        <ListChecks className="h-3.5 w-3.5 text-primary" aria-hidden /> Playbook steps
                      </p>
                      <ul className="list-disc space-y-1 pl-4 text-xs text-navy-700">
                        {e.actions.map((a) => <li key={a}>{a}</li>)}
                      </ul>
                    </div>
                  )}
                  {e.source && (
                    <p className="mt-2 font-mono text-[10px] uppercase tracking-wider text-slate-400">
                      {e.source === 'llm' ? 'AI-phrased · playbook-grounded' : 'Offline incident playbook'}
                    </p>
                  )}
                </div>
              </div>
            ),
          )}

          {sending && (
            <div className="flex items-center gap-2 pl-10 text-sm text-slate-400">
              <span className="flex gap-1">
                <i className="h-1.5 w-1.5 animate-bounce rounded-full bg-slate-400 [animation-delay:-0.2s]" />
                <i className="h-1.5 w-1.5 animate-bounce rounded-full bg-slate-400 [animation-delay:-0.1s]" />
                <i className="h-1.5 w-1.5 animate-bounce rounded-full bg-slate-400" />
              </span>
              Advisor is thinking…
            </div>
          )}
        </div>

        <div className="border-t border-line bg-white p-3">
          {entries.length === 0 && (
            <div className="mb-3 flex flex-wrap gap-2">
              {SUGGESTIONS.map((s) => (
                <button key={s} onClick={() => void send(s)} className="rounded-full border border-line px-3 py-1 text-xs text-navy-700 hover:border-primary hover:bg-primary-soft hover:text-primary">
                  {s}
                </button>
              ))}
            </div>
          )}
          <form onSubmit={onSubmit} className="flex items-end gap-2">
            <textarea
              ref={inputRef}
              rows={1}
              value={input}
              maxLength={2000}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !e.shiftKey) {
                  e.preventDefault();
                  void send(input);
                }
              }}
              placeholder="Ask what to do next…"
              className="input max-h-32 min-h-[42px] resize-none"
              aria-label="Message the advisor"
            />
            <Button type="submit" disabled={!input.trim()} loading={sending} aria-label="Send" className="h-[42px] w-[42px] shrink-0 px-0">
              {!sending && <Send className="h-4 w-4" />}
            </Button>
          </form>
          <p className="mt-2 text-center text-[11px] text-slate-400">Don’t type passwords, OTPs or card numbers — anything sensitive is redacted automatically.</p>
        </div>
      </aside>
    </div>,
    document.body,
  );
}
