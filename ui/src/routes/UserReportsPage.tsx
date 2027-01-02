import { useEffect, useState } from 'react';
import useSWR from 'swr';
import { apiFetch, apiJSON, messageFromError } from '../lib/api';
import { paginationWindow } from '../lib/utils';
import { motion, AnimatePresence } from 'framer-motion';
import {
  MessageSquareWarning,
  ShieldAlert,
  CheckCircle2,
  XCircle,
  Loader2,
  ChevronLeft,
  ChevronRight,
  ShieldCheck,
  Search,
  Filter,
} from 'lucide-react';
import { InfoTooltip } from '../components/InfoTooltip';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '../components/ui/select';

interface BlockReport {
  id: number;
  domain: string;
  contact: string;
  note: string;
  status: string;
  created_at: string;
  review_reason: string;
  reviewed_by: string;
  reviewed_at: string;
  resolution_action: string;
}

type ReviewAction = 'allow' | 'resolved' | 'rejected';

interface ReviewDraft {
  report: BlockReport;
  action: ReviewAction;
}

interface ToastMessage {
  id: string;
  message: string;
  type: 'success' | 'error';
}

interface ReportsResponse {
  reports: BlockReport[];
  total: number;
  counts: {
    pending: number;
    resolved: number;
    rejected: number;
  };
}

export function UserReportsPage() {
  const [statusFilter, setStatusFilter] = useState<string>('pending');
  const [searchQuery, setSearchQuery] = useState('');
  const [debouncedSearchQuery, setDebouncedSearchQuery] = useState('');
  const [currentPage, setCurrentPage] = useState(1);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const [reviewDraft, setReviewDraft] = useState<ReviewDraft | null>(null);
  const [reviewReason, setReviewReason] = useState('');
  const [isSubmittingReview, setIsSubmittingReview] = useState(false);
  const itemsPerPage = 12;

  useEffect(() => {
    const timeout = window.setTimeout(() => setDebouncedSearchQuery(searchQuery), 400);
    return () => window.clearTimeout(timeout);
  }, [searchQuery]);

  const showToast = (message: string, type: ToastMessage['type']) => {
    const id = crypto.randomUUID();
    setToasts((previous) => [...previous, { id, message, type }]);
    window.setTimeout(() => {
      setToasts((previous) => previous.filter((toast) => toast.id !== id));
    }, 5000);
  };

  const offset = (currentPage - 1) * itemsPerPage;
  const url = `/v1/reports?limit=${itemsPerPage}&offset=${offset}${statusFilter !== 'all' ? `&status=${statusFilter}` : ''}${debouncedSearchQuery ? `&q=${encodeURIComponent(debouncedSearchQuery)}` : ''}`;
  const { data, error, mutate } = useSWR<ReportsResponse>(url, apiFetch, { keepPreviousData: true });

  const totalItems = data?.total || 0;
  const totalPages = Math.max(1, Math.ceil(totalItems / itemsPerPage));
  const safeCurrentPage = Math.min(currentPage, totalPages);

  useEffect(() => {
    setCurrentPage((page) => Math.min(page, totalPages));
  }, [totalPages]);

  const openReview = (report: BlockReport, action: ReviewAction) => {
    setReviewDraft({ report, action });
    setReviewReason('');
  };

  const closeReview = () => {
    if (isSubmittingReview) return;
    setReviewDraft(null);
    setReviewReason('');
  };

  const submitReview = async () => {
    if (!reviewDraft) return;
    const reason = reviewReason.trim();
    if (reason.length < 8) {
      showToast('Review reason must contain at least 8 characters.', 'error');
      return;
    }

    const draft = reviewDraft;
    setIsSubmittingReview(true);
    try {
      if (draft.action === 'allow') {
        await apiJSON(
          '/v1/overrides/review-false-positive',
          {
            report_id: draft.report.id,
            domain: draft.report.domain,
            reason,
            source: 'user_reports',
            previous_action: 'block',
          },
          { method: 'POST' },
        );
      } else {
        await apiJSON(
          '/v1/reports/status',
          {
            id: draft.report.id,
            status: draft.action,
            reason,
          },
          { method: 'POST' },
        );
      }
      setReviewDraft(null);
      setReviewReason('');
      void mutate().then(() => {
        if (draft.action === 'allow') {
          showToast(`Allowed ${draft.report.domain} and resolved related pending reports.`, 'success');
        } else if (draft.action === 'resolved') {
          showToast(
            `Resolved the report and allowed ${draft.report.domain}. The domain is no longer blocked.`,
            'success',
          );
        } else {
          showToast('Report rejected.', 'success');
        }
      });
    } catch (err) {
      showToast(`Failed to apply review: ${messageFromError(err)}`, 'error');
    } finally {
      setIsSubmittingReview(false);
    }
  };

  const isLoading = !data && !error;
  const currentItems = data?.reports || [];

  return (
    <motion.div
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      className="space-y-8 max-w-7xl mx-auto p-4 lg:p-8 pb-32"
    >
      {/* Header */}
      <motion.div
        initial={{ opacity: 0, y: -20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.3, ease: 'easeOut' }}
        className="flex flex-col md:flex-row md:items-center justify-between gap-6"
      >
        <div>
          <div className="hidden sm:block text-amber-600 font-bold uppercase tracking-wider text-xs mb-1.5 pl-1">
            Feedback
          </div>
          <div className="flex items-center gap-2.5">
            <MessageSquareWarning size={24} className="text-amber-500" />
            <h1 className="text-3xl font-bold text-slate-900 tracking-tight leading-none">User Reports</h1>
            <InfoTooltip content="Review and resolve suspicious domains or false-positives reported by users." />
          </div>
        </div>
      </motion.div>

      <section className="grid grid-cols-3 gap-2 sm:gap-3" aria-label="Report queue summary">
        {[
          {
            label: 'Pending',
            value: data?.counts?.pending ?? 0,
            tone: 'text-amber-700 bg-amber-50 border-amber-200',
          },
          {
            label: 'Resolved',
            value: data?.counts?.resolved ?? 0,
            tone: 'text-blue-700 bg-blue-50 border-blue-200',
          },
          {
            label: 'Rejected',
            value: data?.counts?.rejected ?? 0,
            tone: 'text-rose-700 bg-rose-50 border-rose-200',
          },
        ].map((item) => (
          <div key={item.label} className={`rounded-2xl border px-3 py-3 sm:px-5 sm:py-4 ${item.tone}`}>
            <div className="text-xl font-bold tabular-nums sm:text-2xl">{item.value}</div>
            <div className="mt-1 text-[11px] font-semibold uppercase leading-tight tracking-wide opacity-75 sm:text-xs">
              {item.label}
            </div>
          </div>
        ))}
      </section>

      {/* Controls Section */}
      <section className="bg-transparent border border-black/5 rounded-3xl p-4 sm:p-6 shadow-sm relative overflow-hidden">
        <div className="flex flex-col sm:flex-row gap-3 sm:gap-4">
          <div className="relative flex-1">
            <Search className="absolute left-4 top-1/2 -translate-y-1/2 w-5 h-5 text-slate-400" />
            <input
              type="text"
              placeholder="Search reports"
              value={searchQuery}
              onChange={(e) => {
                setSearchQuery(e.target.value);
                setCurrentPage(1);
              }}
              className="w-full h-12 !pl-12 !pr-4 bg-white/80 border border-slate-200 rounded-xl text-sm focus:outline-none focus:ring-2 focus:ring-slate-100 focus:border-slate-300 transition-[color,background-color,border-color,box-shadow,transform,opacity] shadow-sm"
            />
          </div>

          <div className="w-full sm:w-48 shrink-0">
            <Select
              value={statusFilter}
              onValueChange={(val: any) => {
                setStatusFilter(val);
                setCurrentPage(1);
              }}
            >
              <motion.div
                whileHover={{ scale: 1.02, y: -1 }}
                whileTap={{ scale: 0.95, y: 0 }}
                transition={{ type: 'spring', stiffness: 500, damping: 15 }}
              >
                <SelectTrigger className="w-full bg-white/80 border-slate-200 rounded-xl px-4 py-3 text-sm outline-none focus:ring-2 focus:ring-slate-100 focus:border-slate-300 text-slate-700 font-medium h-12 shadow-sm">
                  <div className="flex items-center gap-2">
                    <Filter className="w-4 h-4 text-slate-400" />
                    <SelectValue placeholder="Filter Status" />
                  </div>
                </SelectTrigger>
              </motion.div>
              <SelectContent className="rounded-xl border-slate-200 shadow-lg bg-white">
                <SelectItem
                  value="all"
                  className="rounded-lg font-medium text-slate-700 focus:bg-amber-50 cursor-pointer"
                >
                  All Statuses
                </SelectItem>
                <SelectItem
                  value="pending"
                  className="rounded-lg font-medium text-slate-700 focus:bg-amber-50 cursor-pointer"
                >
                  Pending
                </SelectItem>
                <SelectItem
                  value="resolved"
                  className="rounded-lg font-medium text-slate-700 focus:bg-amber-50 cursor-pointer"
                >
                  Resolved
                </SelectItem>
                <SelectItem
                  value="rejected"
                  className="rounded-lg font-medium text-slate-700 focus:bg-amber-50 cursor-pointer"
                >
                  Rejected
                </SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>
      </section>

      {/* Reports Table */}
      <section className="bg-white border border-black/5 rounded-3xl shadow-sm overflow-hidden flex flex-col min-h-[240px] sm:min-h-[400px] relative">
        {error ? (
          <div className="flex-1 flex flex-col items-center justify-center p-8 text-center">
            <ShieldAlert className="w-12 h-12 text-rose-500 mb-4 opacity-50" />
            <h3 className="text-base font-semibold text-slate-800">Failed to load reports</h3>
            <p className="text-sm text-slate-500 mt-1">{messageFromError(error)}</p>
          </div>
        ) : isLoading ? (
          <div className="flex-1 flex items-center justify-center p-8">
            <Loader2 className="w-8 h-8 text-amber-500 animate-spin" />
          </div>
        ) : !data?.reports?.length ? (
          <div className="flex-1 flex flex-col items-center justify-center p-8 text-center">
            <MessageSquareWarning className="w-12 h-12 text-slate-300 mb-4" />
            <h3 className="text-base font-semibold text-slate-800">No Reports Found</h3>
            <p className="hidden sm:block text-sm text-slate-500 mt-1">
              There are no user reports matching your criteria.
            </p>
          </div>
        ) : (
          <>
            <div className="divide-y divide-slate-100/80 sm:hidden">
              {currentItems.map((report) => {
                const statusTone =
                  report.status === 'resolved'
                    ? 'bg-blue-50 text-blue-700 border-blue-200/60'
                    : report.status === 'rejected'
                      ? 'bg-rose-50 text-rose-700 border-rose-200/60'
                      : 'bg-amber-50 text-amber-700 border-amber-200/60';
                return (
                  <article key={report.id} className="space-y-3 p-4">
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0">
                        <span
                          className="block truncate font-mono text-sm font-medium text-slate-700"
                          title={report.domain}
                        >
                          {report.domain}
                        </span>
                        <span className="mt-1 block text-xs text-slate-400">
                          {new Date(report.created_at).toLocaleString()}
                        </span>
                      </div>
                      <span
                        className={`inline-flex shrink-0 items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium ${statusTone}`}
                      >
                        {report.status.charAt(0).toUpperCase() + report.status.slice(1)}
                      </span>
                    </div>
                    <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1.5 text-xs">
                      <dt className="text-slate-400">Contact</dt>
                      <dd className="min-w-0 truncate text-slate-600" title={report.contact || 'Anonymous'}>
                        {report.contact || <span className="italic text-slate-400">Anonymous</span>}
                      </dd>
                      <dt className="text-slate-400">Note</dt>
                      <dd className="min-w-0 whitespace-pre-wrap break-words text-slate-600">
                        {report.note || '-'}
                      </dd>
                      {report.review_reason ? (
                        <>
                          <dt className="text-slate-400">Review</dt>
                          <dd className="min-w-0 break-words text-slate-400">
                            {report.resolution_action}: {report.review_reason}
                          </dd>
                        </>
                      ) : null}
                    </dl>
                    {report.status !== 'resolved' && (
                      <div className="flex items-center gap-2 pt-1">
                        <button
                          onClick={() => openReview(report, 'allow')}
                          className="inline-flex min-h-[44px] flex-1 items-center justify-center gap-1.5 rounded-xl border border-emerald-200 bg-emerald-50 px-3 text-sm font-medium text-emerald-700 transition-colors hover:bg-emerald-100"
                          title="Allow this domain (Override)"
                          aria-label={`Allow ${report.domain} as a false positive`}
                        >
                          <ShieldCheck className="h-4 w-4" />
                          Allow
                        </button>
                        <button
                          onClick={() => openReview(report, 'resolved')}
                          className="inline-flex h-11 w-11 items-center justify-center rounded-xl text-slate-400 transition-colors hover:bg-blue-50 hover:text-blue-600"
                          title="Resolve the report and stop blocking this domain"
                          aria-label={`Resolve the report for ${report.domain} and stop blocking it`}
                        >
                          <CheckCircle2 className="h-5 w-5" />
                        </button>
                        <button
                          onClick={() => openReview(report, 'rejected')}
                          className="inline-flex h-11 w-11 items-center justify-center rounded-xl text-slate-400 transition-colors hover:bg-rose-50 hover:text-rose-600"
                          title="Reject Report"
                          aria-label={`Reject the report for ${report.domain}`}
                        >
                          <XCircle className="h-5 w-5" />
                        </button>
                      </div>
                    )}
                  </article>
                );
              })}
            </div>

            <div className="hidden sm:block overflow-x-auto flex-1">
              <table className="w-full text-left text-sm sm:text-base whitespace-nowrap min-w-[860px]">
                <thead className="bg-slate-50/50 text-slate-500 border-b border-slate-200/50">
                  <tr>
                    <th className="px-4 sm:px-6 py-3 sm:py-4 font-medium w-64">Domain</th>
                    <th className="px-4 sm:px-6 py-3 sm:py-4 font-medium w-44">Contact</th>
                    <th className="px-4 sm:px-6 py-3 sm:py-4 font-medium w-64">Note</th>
                    <th className="px-4 sm:px-6 py-3 sm:py-4 font-medium w-28 text-center">Status</th>
                    <th className="px-4 sm:px-6 py-3 sm:py-4 font-medium w-48 text-center">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100/80">
                  <AnimatePresence mode="popLayout">
                    {currentItems.map((report) => (
                      <motion.tr
                        key={report.id}
                        initial={{ opacity: 0, y: 10 }}
                        animate={{ opacity: 1, y: 0 }}
                        exit={{ opacity: 0, scale: 0.95, transition: { duration: 0.2 } }}
                        className="hover:bg-slate-50/50 transition-colors group"
                      >
                        <td className="px-4 sm:px-6 py-3 sm:py-4 w-64">
                          <span
                            className="font-medium text-slate-700 font-mono block truncate max-w-[230px]"
                            title={report.domain}
                          >
                            {report.domain}
                          </span>
                          <span className="text-xs text-slate-400 block mt-1">
                            {new Date(report.created_at).toLocaleString()}
                          </span>
                        </td>
                        <td className="px-4 sm:px-6 py-3 sm:py-4 w-44">
                          <span
                            className="text-slate-600 truncate max-w-[160px] inline-block"
                            title={report.contact || 'Anonymous'}
                          >
                            {report.contact || <span className="text-slate-400 italic">Anonymous</span>}
                          </span>
                        </td>
                        <td className="px-4 sm:px-6 py-3 sm:py-4 w-64">
                          <span className="text-slate-600 truncate max-w-[230px] block" title={report.note}>
                            {report.note || '-'}
                          </span>
                          {report.review_reason ? (
                            <span
                              className="mt-1 block max-w-[230px] truncate text-xs text-slate-400"
                              title={`${report.resolution_action}: ${report.review_reason} — ${report.reviewed_by} at ${report.reviewed_at}`}
                            >
                              {report.resolution_action}: {report.review_reason}
                            </span>
                          ) : null}
                        </td>
                        <td className="px-4 sm:px-6 py-3 sm:py-4 w-28 text-center">
                          <span
                            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-sm font-medium border ${
                              report.status === 'resolved'
                                ? 'bg-blue-50 text-blue-700 border-blue-200/60'
                                : report.status === 'rejected'
                                  ? 'bg-rose-50 text-rose-700 border-rose-200/60'
                                  : 'bg-amber-50 text-amber-700 border-amber-200/60'
                            }`}
                          >
                            {report.status.charAt(0).toUpperCase() + report.status.slice(1)}
                          </span>
                        </td>
                        <td className="px-4 sm:px-6 py-3 sm:py-4 text-center w-48">
                          <div className="flex items-center justify-center gap-2">
                            {report.status !== 'resolved' && (
                              <>
                                <button
                                  onClick={() => openReview(report, 'allow')}
                                  className="px-3 py-1.5 text-xs font-medium text-emerald-700 bg-emerald-50 hover:bg-emerald-100 border border-emerald-200 rounded-lg transition-colors flex items-center gap-1.5"
                                  title="Allow this domain (Override)"
                                  aria-label={`Allow ${report.domain} as a false positive`}
                                >
                                  <ShieldCheck className="w-3.5 h-3.5" />
                                  Allow
                                </button>
                                <button
                                  onClick={() => openReview(report, 'resolved')}
                                  className="p-2 text-slate-400 hover:text-blue-600 hover:bg-blue-50 rounded-lg transition-colors"
                                  title="Resolve the report and stop blocking this domain"
                                  aria-label={`Resolve the report for ${report.domain} and stop blocking it`}
                                >
                                  <CheckCircle2 className="w-5 h-5" />
                                </button>
                                <button
                                  onClick={() => openReview(report, 'rejected')}
                                  className="p-2 text-slate-400 hover:text-rose-600 hover:bg-rose-50 rounded-lg transition-colors"
                                  title="Reject Report"
                                  aria-label={`Reject the report for ${report.domain}`}
                                >
                                  <XCircle className="w-5 h-5" />
                                </button>
                              </>
                            )}
                          </div>
                        </td>
                      </motion.tr>
                    ))}
                  </AnimatePresence>
                </tbody>
              </table>
            </div>

            {totalItems > 0 && (
              <div className="flex flex-col sm:flex-row items-center justify-between gap-3 px-4 sm:px-6 py-4 border-t border-slate-200/50 bg-slate-50/30">
                <span className="text-sm text-slate-500">
                  Total: <span className="font-medium text-slate-700">{totalItems}</span>
                </span>
                <div className="flex flex-wrap items-center justify-center gap-1.5">
                  <button
                    onClick={() => setCurrentPage((prev) => Math.max(1, prev - 1))}
                    disabled={safeCurrentPage === 1}
                    aria-label="Previous page"
                    className="inline-flex min-h-[44px] min-w-[44px] items-center justify-center p-2 rounded-lg text-slate-500 hover:text-slate-700 hover:bg-slate-100 active:bg-slate-200 active:scale-95 disabled:opacity-50 disabled:pointer-events-none transition-[color,background-color,border-color,box-shadow,transform,opacity] duration-200"
                  >
                    <ChevronLeft className="w-5 h-5" />
                  </button>
                  <div className="flex items-center gap-1">
                    {paginationWindow(safeCurrentPage, totalPages).map((page, i) =>
                      page === null ? (
                        <span
                          key={`gap-${i}`}
                          className="min-w-[24px] h-9 flex items-center justify-center text-sm text-slate-400 select-none"
                        >
                          …
                        </span>
                      ) : (
                        <button
                          key={page}
                          onClick={() => setCurrentPage(page)}
                          aria-label={`Page ${page}`}
                          aria-current={safeCurrentPage === page ? 'page' : undefined}
                          className={`min-w-[40px] h-10 flex items-center justify-center rounded-lg text-sm font-medium active:scale-95 transition-[color,background-color,border-color,box-shadow,transform,opacity] duration-200 ${
                            safeCurrentPage === page
                              ? 'bg-amber-50 text-amber-600 font-semibold'
                              : 'text-slate-600 hover:bg-slate-100 active:bg-slate-200'
                          }`}
                        >
                          {page}
                        </button>
                      ),
                    )}
                  </div>
                  <button
                    onClick={() => setCurrentPage((prev) => Math.min(totalPages, prev + 1))}
                    disabled={safeCurrentPage === totalPages}
                    aria-label="Next page"
                    className="inline-flex min-h-[44px] min-w-[44px] items-center justify-center p-2 rounded-lg text-slate-500 hover:text-slate-700 hover:bg-slate-100 active:bg-slate-200 active:scale-95 disabled:opacity-50 disabled:pointer-events-none transition-[color,background-color,border-color,box-shadow,transform,opacity] duration-200"
                  >
                    <ChevronRight className="w-5 h-5" />
                  </button>
                </div>
              </div>
            )}
          </>
        )}
      </section>

      <AnimatePresence>
        {reviewDraft ? (
          <motion.div
            className="fixed inset-0 z-[180] flex items-center justify-center bg-slate-950/45 p-4 backdrop-blur-sm"
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onMouseDown={(event) => {
              if (event.target === event.currentTarget) closeReview();
            }}
          >
            <motion.div
              role="dialog"
              aria-modal="true"
              aria-labelledby="review-dialog-title"
              initial={{ opacity: 0, y: 20, scale: 0.98 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, y: 12, scale: 0.98 }}
              className="max-h-[90dvh] w-full max-w-xl overflow-y-auto rounded-3xl border border-white/60 bg-white p-4 shadow-2xl sm:p-6"
            >
              <div className="flex items-start justify-between gap-4">
                <div className="min-w-0">
                  <div className="hidden sm:block text-xs font-bold uppercase tracking-wider text-amber-600">
                    Operator decision
                  </div>
                  <h2 id="review-dialog-title" className="mt-1 text-xl font-bold text-slate-900">
                    {reviewDraft.action === 'allow'
                      ? 'Allow domain as false positive'
                      : reviewDraft.action === 'resolved'
                        ? 'Resolve report and allow the domain'
                        : 'Reject report'}
                  </h2>
                  <p className="mt-2 break-all font-mono text-sm text-slate-600">
                    {reviewDraft.report.domain}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={closeReview}
                  disabled={isSubmittingReview}
                  className="inline-flex h-11 w-11 shrink-0 items-center justify-center rounded-xl text-slate-400 transition-colors hover:bg-slate-100 hover:text-slate-700 disabled:opacity-50"
                  aria-label="Close review dialog"
                >
                  <XCircle className="h-5 w-5" />
                </button>
              </div>

              <label htmlFor="review-reason" className="mt-6 block text-sm font-semibold text-slate-700">
                Review reason <span className="text-rose-500">*</span>
              </label>
              <textarea
                id="review-reason"
                autoFocus
                rows={5}
                maxLength={2000}
                value={reviewReason}
                onChange={(event) => setReviewReason(event.target.value)}
                placeholder="Verification details, ticket or evidence."
                className="mt-2 w-full resize-y rounded-2xl border border-slate-200 bg-slate-50 px-4 py-3 text-sm text-slate-800 outline-none transition focus:border-amber-400 focus:bg-white focus:ring-4 focus:ring-amber-100"
              />
              <div className="mt-2 flex items-center justify-between text-xs text-slate-400">
                <span>Min 8 characters.</span>
                <span>{reviewReason.length}/2000</span>
              </div>

              {reviewDraft.action === 'allow' || reviewDraft.action === 'resolved' ? (
                <div className="mt-4 rounded-2xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-800">
                  {reviewDraft.action === 'allow'
                    ? 'Creates a global allow override and resolves pending reports for this domain.'
                    : 'Also creates a global allow override and resolves other pending reports for this domain.'}
                </div>
              ) : null}

              <div className="mt-6 flex justify-end gap-3">
                <button
                  type="button"
                  onClick={closeReview}
                  disabled={isSubmittingReview}
                  className="min-h-[44px] rounded-xl border border-slate-200 px-4 py-2.5 text-sm font-semibold text-slate-600 transition hover:bg-slate-50 disabled:opacity-50"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={() => void submitReview()}
                  disabled={isSubmittingReview || reviewReason.trim().length < 8}
                  className={`inline-flex min-h-[44px] items-center gap-2 rounded-xl px-4 py-2.5 text-sm font-semibold text-white transition disabled:cursor-not-allowed disabled:opacity-50 ${
                    reviewDraft.action === 'rejected'
                      ? 'bg-rose-600 hover:bg-rose-700'
                      : reviewDraft.action === 'allow'
                        ? 'bg-emerald-600 hover:bg-emerald-700'
                        : 'bg-blue-600 hover:bg-blue-700'
                  }`}
                >
                  {isSubmittingReview ? <Loader2 className="h-4 w-4 animate-spin" /> : null}
                  Confirm decision
                </button>
              </div>
            </motion.div>
          </motion.div>
        ) : null}
      </AnimatePresence>

      <div
        className="pointer-events-none fixed bottom-24 left-3 right-3 z-[200] flex flex-col-reverse gap-3 sm:bottom-6 sm:left-auto sm:right-6"
        aria-live="polite"
      >
        <AnimatePresence>
          {toasts.map((toast) => (
            <motion.div
              key={toast.id}
              initial={{ opacity: 0, x: 32, scale: 0.96 }}
              animate={{ opacity: 1, x: 0, scale: 1 }}
              exit={{ opacity: 0, x: 32, scale: 0.96 }}
              className={`pointer-events-auto flex w-full items-center gap-3 rounded-xl border px-4 py-3 shadow-lg backdrop-blur-md sm:w-auto sm:max-w-sm ${
                toast.type === 'success'
                  ? 'border-emerald-200 bg-emerald-50/95 text-emerald-800'
                  : 'border-rose-200 bg-rose-50/95 text-rose-800'
              }`}
              role={toast.type === 'error' ? 'alert' : 'status'}
            >
              {toast.type === 'success' ? (
                <CheckCircle2 className="h-5 w-5 shrink-0" />
              ) : (
                <XCircle className="h-5 w-5 shrink-0" />
              )}
              <span className="text-sm font-medium">{toast.message}</span>
              <button
                type="button"
                onClick={() => setToasts((previous) => previous.filter((item) => item.id !== toast.id))}
                className="rounded p-1 opacity-60 transition-opacity hover:opacity-100"
                aria-label="Dismiss notification"
              >
                <XCircle className="h-4 w-4" />
              </button>
            </motion.div>
          ))}
        </AnimatePresence>
      </div>
    </motion.div>
  );
}
