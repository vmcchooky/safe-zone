import { useEffect, useState } from 'react';
import useSWR from 'swr';
import { apiFetch, apiJSON, messageFromError } from '../lib/api';
import { paginationWindow } from '../lib/utils';
import { motion, AnimatePresence } from 'framer-motion';
import { useForm, Controller } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import * as z from 'zod';
import {
  ShieldAlert,
  Plus,
  Trash2,
  CheckCircle2,
  XCircle,
  Loader2,
  ChevronLeft,
  ChevronRight,
} from 'lucide-react';
import { InfoTooltip } from '../components/InfoTooltip';
import { BrandsCard } from '../components/BrandsCard';
import { useDialog } from '../components/DialogContext';
import { READ_ONLY_HINT, useCanMutate } from '../auth/AuthProvider';

const overrideSchema = z.object({
  domain: z
    .string()
    .min(1, 'Domain is required')
    .regex(/^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/, 'Invalid domain format'),
  action: z.enum(['allow', 'block']),
  reason: z.string().max(200, 'Reason too long').optional(),
});

type OverrideFormValues = z.infer<typeof overrideSchema>;

interface Override {
  domain: string;
  action: 'allow' | 'block';
  reason: string;
  source?: string;
  created_at: string;
}

const ITEMS_PER_PAGE = 12;

export function OverridesPage() {
  const [currentPage, setCurrentPage] = useState(1);
  const { data, error, mutate } = useSWR<{ items: Override[]; total?: number }>(
    `/v1/overrides?limit=${ITEMS_PER_PAGE}&offset=${(currentPage - 1) * ITEMS_PER_PAGE}`,
    apiFetch,
    { keepPreviousData: true },
  );
  const { alert, confirm } = useDialog();
  const canMutate = useCanMutate();

  const {
    register,
    handleSubmit,
    control,
    reset,
    formState: { errors },
  } = useForm<OverrideFormValues>({
    resolver: zodResolver(overrideSchema),
    defaultValues: {
      domain: '',
      action: 'block',
      reason: '',
    },
  });

  const [isSubmitting, setIsSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState('');

  const onSubmit = async (data: OverrideFormValues) => {
    if (!canMutate) {
      setSubmitError(READ_ONLY_HINT);
      return;
    }
    setIsSubmitting(true);
    setSubmitError('');

    try {
      await apiJSON(
        '/v1/overrides',
        {
          domain: data.domain.trim(),
          action: data.action,
          reason: data.reason?.trim() || 'Manual override',
        },
        { method: 'POST' },
      );

      reset();
      mutate();
    } catch (err) {
      setSubmitError(messageFromError(err));
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleDelete = async (domain: string) => {
    if (!canMutate) {
      await alert({ message: READ_ONLY_HINT, type: 'error' });
      return;
    }
    if (!(await confirm(`Delete override for ${domain}?`))) return;
    const previousData = data;
    if (previousData) {
      await mutate(
        {
          items: previousData.items.filter((o) => o.domain !== domain),
          total: Math.max(0, (previousData.total ?? previousData.items.length) - 1),
        },
        { revalidate: false },
      );
    }
    try {
      await apiFetch(`/v1/overrides?domain=${encodeURIComponent(domain)}`, { method: 'DELETE' });
      mutate();
    } catch (err) {
      if (previousData) {
        await mutate(previousData, { revalidate: false });
      }
      await alert({
        message: `Failed to delete override for ${domain}: ${messageFromError(err)}`,
        type: 'error',
      });
      void mutate();
    }
  };

  const isLoading = !data && !error;

  const totalItems = data?.total ?? data?.items?.length ?? 0;
  const totalPages = Math.max(1, Math.ceil(totalItems / ITEMS_PER_PAGE));
  const safeCurrentPage = Math.min(currentPage, totalPages);
  const currentItems = data?.items || [];

  // Deletions can shrink the list under the current page; step back to the
  // last valid page instead of showing an empty window.
  useEffect(() => {
    if (data && currentPage > totalPages) {
      setCurrentPage(totalPages);
    }
  }, [data, currentPage, totalPages]);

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
          <div className="hidden sm:block text-sky-600 font-bold uppercase tracking-wider text-xs mb-1.5 pl-1">
            Policy Controls
          </div>
          <div className="flex items-center gap-2.5">
            <ShieldAlert size={24} className="text-sky-500" />
            <h1 className="text-3xl font-bold text-slate-900 tracking-tight leading-none">
              Domain Overrides
            </h1>
            <InfoTooltip content="Manage custom allow and block lists to bypass automated threat intelligence." />
          </div>
        </div>
      </motion.div>

      {/* Add Override Form */}
      <section className="bg-transparent border border-black/5 rounded-3xl p-4 sm:p-6 shadow-sm relative overflow-hidden">
        <h2 className="text-base font-semibold text-slate-800 mb-4 flex items-center gap-2">
          <Plus className="w-5 h-5 text-pink-500" />
          Add New Override
        </h2>

        <form
          onSubmit={handleSubmit(onSubmit)}
          className="flex flex-col sm:flex-row sm:flex-wrap items-stretch sm:items-start gap-3 sm:gap-4"
        >
          <div className="w-full sm:w-72 sm:shrink-0 space-y-1">
            <input
              type="text"
              placeholder="Domain"
              {...register('domain')}
              className={`w-full h-11 px-4 bg-white/80 border rounded-xl text-sm focus:outline-none focus:ring-2 transition-[color,background-color,border-color,box-shadow,transform,opacity] shadow-sm ${errors.domain ? 'border-rose-400 focus:ring-rose-500/20 focus:border-rose-500' : 'border-slate-200 focus:ring-blue-500/20 focus:border-blue-500'}`}
              disabled={isSubmitting}
            />
            {errors.domain && <p className="text-rose-500 text-xs pl-1">{errors.domain.message}</p>}
          </div>

          <Controller
            name="action"
            control={control}
            render={({ field }) => (
              <motion.button
                whileHover={{ scale: 1.02, y: -1 }}
                whileTap={{ scale: 0.95, y: 0 }}
                transition={{ type: 'spring', stiffness: 500, damping: 15 }}
                type="button"
                onClick={() => field.onChange(field.value === 'allow' ? 'block' : 'allow')}
                className={`w-full sm:w-32 h-11 rounded-xl text-sm font-medium transition-colors duration-200 shadow-sm flex items-center justify-center gap-2 shrink-0 ${
                  field.value === 'allow'
                    ? 'bg-emerald-50 text-emerald-700 border border-emerald-200 hover:bg-emerald-100'
                    : 'bg-rose-50 text-rose-700 border border-rose-200 hover:bg-rose-100'
                }`}
              >
                {field.value === 'allow' ? (
                  <CheckCircle2 className="w-4 h-4" />
                ) : (
                  <XCircle className="w-4 h-4" />
                )}
                {field.value === 'allow' ? 'Allow' : 'Block'}
              </motion.button>
            )}
          />

          <div className="w-full sm:flex-1 sm:min-w-[200px] space-y-1">
            <input
              type="text"
              placeholder="Reason (optional)"
              {...register('reason')}
              className={`w-full h-11 px-4 bg-white/80 border rounded-xl text-sm focus:outline-none focus:ring-2 transition-[color,background-color,border-color,box-shadow,transform,opacity] shadow-sm ${errors.reason ? 'border-rose-400 focus:ring-rose-500/20 focus:border-rose-500' : 'border-slate-200 focus:ring-blue-500/20 focus:border-blue-500'}`}
              disabled={isSubmitting}
            />
            {errors.reason && <p className="text-rose-500 text-xs pl-1">{errors.reason.message}</p>}
          </div>

          <motion.button
            whileHover={{ scale: 1.02, y: -1 }}
            whileTap={{ scale: 0.95, y: 0 }}
            transition={{ type: 'spring', stiffness: 500, damping: 15 }}
            type="submit"
            disabled={isSubmitting || !canMutate}
            title={canMutate ? 'Add the override' : READ_ONLY_HINT}
            className="w-full sm:w-24 h-11 bg-slate-900 text-white text-sm font-medium rounded-xl hover:bg-slate-800 focus:outline-none focus:ring-2 focus:ring-slate-900/20 disabled:opacity-50 disabled:pointer-events-none transition-colors duration-200 shadow-sm flex items-center justify-center shrink-0"
          >
            {isSubmitting ? <Loader2 className="w-4 h-4 animate-spin" /> : 'Add'}
          </motion.button>
        </form>
        {submitError && (
          <p className="mt-3 text-sm text-rose-600 bg-rose-50 p-3 rounded-lg border border-rose-100">
            {submitError}
          </p>
        )}
      </section>

      {/* Overrides Table */}
      <section className="bg-white border border-black/5 rounded-3xl shadow-sm overflow-hidden flex flex-col min-h-[240px] sm:min-h-[400px] relative">
        {error ? (
          <div className="flex-1 flex flex-col items-center justify-center p-8 text-center">
            <ShieldAlert className="w-12 h-12 text-rose-500 mb-4 opacity-50" />
            <h3 className="text-base font-semibold text-slate-800">Failed to load overrides</h3>
            <p className="text-sm text-slate-500 mt-1">{messageFromError(error)}</p>
          </div>
        ) : isLoading ? (
          <div className="flex-1 flex items-center justify-center p-8">
            <Loader2 className="w-8 h-8 text-blue-500 animate-spin" />
          </div>
        ) : !data?.items?.length ? (
          <div className="flex-1 flex flex-col items-center justify-center p-8 text-center">
            <ShieldAlert className="w-12 h-12 text-slate-300 mb-4" />
            <h3 className="text-base font-semibold text-slate-800">No Overrides Found</h3>
            <p className="hidden sm:block text-sm text-slate-500 mt-1">
              Custom allow and block rules will appear here.
            </p>
          </div>
        ) : (
          <>
            <div className="overflow-x-auto flex-1">
              <table className="w-full text-left text-sm sm:text-base whitespace-nowrap min-w-[720px]">
                <thead className="bg-slate-50/50 text-slate-500 border-b border-slate-200/50">
                  <tr>
                    <th className="px-4 sm:px-6 py-3 sm:py-4 font-medium w-72">Domain</th>
                    <th className="px-4 sm:px-6 py-3 sm:py-4 font-medium w-28 text-center">Action</th>
                    <th className="px-4 sm:px-6 py-3 sm:py-4 font-medium">Reason</th>
                    <th className="px-4 sm:px-6 py-3 sm:py-4 font-medium w-24">Source</th>
                    <th className="px-4 sm:px-6 py-3 sm:py-4 font-medium text-right w-24 max-sm:sticky max-sm:right-0 max-sm:z-10 max-sm:bg-slate-50 max-sm:shadow-[-8px_0_12px_-12px_rgba(15,23,42,0.25)]">
                      Manage
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100/80">
                  <AnimatePresence mode="popLayout">
                    {currentItems.map((override) => (
                      <motion.tr
                        key={override.domain}
                        initial={{ opacity: 0, y: 10 }}
                        animate={{ opacity: 1, y: 0 }}
                        exit={{ opacity: 0, scale: 0.95, transition: { duration: 0.2 } }}
                        className="hover:bg-slate-50/50 transition-colors group"
                      >
                        <td className="px-4 sm:px-6 py-3 sm:py-4 w-72">
                          <span
                            className="font-medium text-slate-700 font-mono block truncate max-w-[260px]"
                            title={override.domain}
                          >
                            {override.domain}
                          </span>
                        </td>
                        <td className="px-4 sm:px-6 py-3 sm:py-4 w-28 text-center">
                          <span
                            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-sm font-medium border ${
                              override.action === 'allow'
                                ? 'bg-emerald-50 text-emerald-700 border-emerald-200/60'
                                : 'bg-rose-50 text-rose-700 border-rose-200/60'
                            }`}
                          >
                            {override.action === 'allow' ? (
                              <CheckCircle2 className="w-3.5 h-3.5" />
                            ) : (
                              <XCircle className="w-3.5 h-3.5" />
                            )}
                            {override.action.charAt(0).toUpperCase() + override.action.slice(1)}
                          </span>
                        </td>
                        <td className="px-4 sm:px-6 py-3 sm:py-4">
                          <span
                            className="text-slate-600 truncate max-w-xs inline-block"
                            title={override.reason}
                          >
                            {override.reason}
                          </span>
                        </td>
                        <td className="px-4 sm:px-6 py-3 sm:py-4">
                          <span className="text-slate-500 text-sm px-2 py-1 bg-slate-100 rounded-md">
                            {override.source || 'manual'}
                          </span>
                        </td>
                        <td className="px-4 sm:px-6 py-3 sm:py-4 text-right w-24 max-sm:sticky max-sm:right-0 max-sm:z-10 max-sm:bg-white">
                          <button
                            onClick={() => handleDelete(override.domain)}
                            disabled={!canMutate}
                            className="inline-flex items-center justify-center min-w-[40px] min-h-[40px] p-2 text-slate-400 hover:text-rose-600 hover:bg-rose-50 rounded-lg transition-colors opacity-100 sm:opacity-0 sm:group-hover:opacity-100 focus:opacity-100 disabled:opacity-40 disabled:cursor-not-allowed disabled:hover:text-slate-400 disabled:hover:bg-transparent"
                            title={canMutate ? 'Delete Override' : READ_ONLY_HINT}
                            aria-label={`Delete the override for ${override.domain}`}
                          >
                            <Trash2 className="w-4 h-4" />
                          </button>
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
                    className="inline-flex items-center justify-center min-w-[44px] min-h-[44px] p-2 rounded-lg text-slate-500 hover:text-slate-700 hover:bg-slate-100 active:bg-slate-200 active:scale-95 disabled:opacity-50 disabled:pointer-events-none transition-[color,background-color,border-color,box-shadow,transform,opacity] duration-200"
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
                              ? 'bg-blue-50 text-blue-600 font-semibold'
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
                    className="inline-flex items-center justify-center min-w-[44px] min-h-[44px] p-2 rounded-lg text-slate-500 hover:text-slate-700 hover:bg-slate-100 active:bg-slate-200 active:scale-95 disabled:opacity-50 disabled:pointer-events-none transition-[color,background-color,border-color,box-shadow,transform,opacity] duration-200"
                  >
                    <ChevronRight className="w-5 h-5" />
                  </button>
                </div>
              </div>
            )}
          </>
        )}
      </section>

      <BrandsCard />
    </motion.div>
  );
}
