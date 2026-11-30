import { useEffect, useState } from 'react';
import { Megaphone, Radar, Search, ThumbsUp } from 'lucide-react';
import { errorMessage } from '../api/client';
import { radarApi, type RadarQuery } from '../api/endpoints';
import type { Channel, Report } from '../api/types';
import { RedactedText } from '../components/Redacted';
import { ReportScamModal } from '../components/ReportScamModal';
import { Button } from '../components/ui/Button';
import { Card, Chip, EmptyState, ErrorBanner, PageHeader, Spinner } from '../components/ui/primitives';
import { useToast } from '../components/ui/Toast';
import { cn, timeAgo } from '../lib/format';
import { useDebounced } from '../lib/hooks';
import { CHANNEL_META, THREAT_CATEGORIES, categoryLabel } from '../lib/meta';

const PAGE_SIZE = 10;

export default function RadarPage() {
  const toast = useToast();
  const [q, setQ] = useState('');
  const [channel, setChannel] = useState<Channel | ''>('');
  const [category, setCategory] = useState('');
  const [sort, setSort] = useState<'recent' | 'upvotes'>('recent');
  const [page, setPage] = useState(1);
  const [items, setItems] = useState<Report[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const [reportOpen, setReportOpen] = useState(false);
  const [voting, setVoting] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const debouncedQ = useDebounced(q.trim(), 350);

  // Reset to page 1 whenever the filters change
  useEffect(() => setPage(1), [debouncedQ, channel, category, sort]);

  useEffect(() => {
    let cancelled = false;
    const query: RadarQuery = { q: debouncedQ || undefined, channel: channel || undefined, category: category || undefined, sort, page, limit: PAGE_SIZE };
    setLoading(true);
    setError(null);
    radarApi
      .list(query)
      .then((res) => {
        if (cancelled) return;
        setItems((prev) => (page === 1 ? res.items : [...prev, ...res.items]));
        setTotal(res.total);
      })
      .catch((err) => !cancelled && setError(err))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, [debouncedQ, channel, category, sort, page, reloadKey]);

  async function vote(report: Report) {
    setVoting(report.id);
    // optimistic update
    const optimistic = { hasVoted: !report.hasVoted, upvoteCount: report.upvoteCount + (report.hasVoted ? -1 : 1) };
    setItems((all) => all.map((r) => (r.id === report.id ? { ...r, ...optimistic } : r)));
    try {
      const res = await radarApi.vote(report.id);
      setItems((all) => all.map((r) => (r.id === report.id ? { ...r, ...res } : r)));
    } catch (err) {
      setItems((all) => all.map((r) => (r.id === report.id ? report : r)));
      toast(errorMessage(err), 'error');
    } finally {
      setVoting(null);
    }
  }

  const filtersActive = Boolean(debouncedQ || channel || category);

  return (
    <div>
      <PageHeader
        eyebrow="Community intelligence"
        title="Community Scam Radar"
        description="Scams reported by the community and verified by our SOC team. Confirm a sighting if you received the same thing."
        actions={<Button onClick={() => setReportOpen(true)} icon={<Megaphone className="h-4 w-4" />}>Report a scam</Button>}
      />

      <Card className="mb-6 p-3 sm:p-4">
        <div className="grid gap-3 md:grid-cols-[minmax(0,1fr)_180px_220px_180px]">
          <label className="relative">
            <span className="sr-only">Search reports</span>
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" aria-hidden />
            <input className="input pl-9" placeholder="Search titles, content, domains…" value={q} onChange={(e) => setQ(e.target.value)} />
          </label>
          <select className="input" aria-label="Channel" value={channel} onChange={(e) => setChannel(e.target.value as Channel | '')}>
            <option value="">All channels</option>
            {(Object.keys(CHANNEL_META) as Channel[]).map((c) => <option key={c} value={c}>{CHANNEL_META[c].label}</option>)}
          </select>
          <select className="input" aria-label="Scam type" value={category} onChange={(e) => setCategory(e.target.value)}>
            <option value="">All scam types</option>
            {THREAT_CATEGORIES.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
          </select>
          <select className="input" aria-label="Sort" value={sort} onChange={(e) => setSort(e.target.value as 'recent' | 'upvotes')}>
            <option value="recent">Most recent</option>
            <option value="upvotes">Most confirmed</option>
          </select>
        </div>
      </Card>

      <div className="mb-3 flex items-center justify-between text-sm text-slate-500">
        <span className="tabular">{loading && page === 1 ? 'Searching…' : `${total.toLocaleString()} verified report${total === 1 ? '' : 's'}`}</span>
        {filtersActive && (
          <button className="font-medium text-primary hover:underline" onClick={() => { setQ(''); setChannel(''); setCategory(''); }}>
            Clear filters
          </button>
        )}
      </div>

      {error ? <ErrorBanner error={error} onRetry={() => { setPage(1); setReloadKey((k) => k + 1); }} /> : null}

      {loading && page === 1 ? (
        <Card><Spinner /></Card>
      ) : items.length === 0 && !error ? (
        <Card>
          <EmptyState
            icon={<Radar className="h-6 w-6" />}
            title={filtersActive ? 'No reports match your filters' : 'No verified reports yet'}
            description={filtersActive ? 'Try a broader search.' : 'Be the first to warn others.'}
            action={<Button variant="secondary" onClick={() => setReportOpen(true)}>Report a scam</Button>}
          />
        </Card>
      ) : (
        <ul className="space-y-4">
          {items.map((r) => {
            const ch = CHANNEL_META[r.channel];
            const ChannelIcon = ch.icon;
            return (
              <li key={r.id}>
                <Card className="flex flex-col gap-4 p-5 sm:flex-row">
                  <div className="min-w-0 flex-1">
                    <div className="mb-2 flex flex-wrap items-center gap-2">
                      <Chip><ChannelIcon className="h-3.5 w-3.5" aria-hidden />{ch.label}</Chip>
                      <Chip className="bg-danger-soft text-danger-ink">{categoryLabel(r.threatCategory)}</Chip>
                      <span className="text-xs text-slate-400">{timeAgo(r.createdAt)}</span>
                    </div>
                    <h2 className="font-heading text-lg font-semibold leading-snug">
                      <RedactedText text={r.title} compact />
                    </h2>
                    <p className="mt-1.5 line-clamp-3 text-sm leading-6 text-navy-700">
                      <RedactedText text={r.sanitizedContent} compact />
                    </p>
                    {r.indicator && (
                      <p className="mt-3 inline-flex max-w-full items-center gap-2 rounded-md bg-slate-50 px-2 py-1 ring-1 ring-inset ring-line">
                        <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">IOC</span>
                        <span className="truncate font-mono text-[13px] text-danger-ink"><RedactedText text={r.indicator} compact /></span>
                      </p>
                    )}
                  </div>
                  <div className="flex shrink-0 items-center gap-3 sm:flex-col sm:items-end sm:justify-between">
                    <button
                      onClick={() => vote(r)}
                      disabled={voting === r.id}
                      aria-pressed={r.hasVoted}
                      className={cn(
                        'flex items-center gap-2 rounded-xl border px-3 py-2 text-sm font-medium transition',
                        r.hasVoted ? 'border-primary bg-primary text-white hover:bg-primary-hover' : 'border-line bg-white text-navy hover:border-primary hover:text-primary',
                      )}
                    >
                      <ThumbsUp className="h-4 w-4" aria-hidden />
                      <span>{r.hasVoted ? 'Sighting confirmed' : 'Confirm sighting'}</span>
                      <span className={cn('tabular rounded-md px-1.5 font-mono text-xs', r.hasVoted ? 'bg-white/20' : 'bg-slate-100 text-navy')}>{r.upvoteCount}</span>
                    </button>
                  </div>
                </Card>
              </li>
            );
          })}
        </ul>
      )}

      {items.length > 0 && items.length < total && (
        <div className="mt-6 flex justify-center">
          <Button variant="secondary" loading={loading && page > 1} onClick={() => setPage((p) => p + 1)}>
            Load more
          </Button>
        </div>
      )}

      <ReportScamModal open={reportOpen} onClose={() => setReportOpen(false)} />
    </div>
  );
}
