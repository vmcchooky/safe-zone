import React, { useState } from 'react';
import { READ_ONLY_HINT, useCanMutate } from '../auth/AuthProvider';
import {
  HardDrive,
  Activity,
  RefreshCw,
  Download,
  Database,
  Server,
  AlertCircle,
  Loader2,
  Cpu,
  Archive,
  FileText,
  Globe,
  ShieldAlert,
  CheckCircle2,
  XCircle,
  BarChart2,
} from 'lucide-react';
import { motion } from 'framer-motion';
import useSWR from 'swr';
import { apiFetch } from '../lib/api';
import type { AgentStatus, CoreStatus, MetricsResponse } from '../lib/types';
import { InfoTooltip } from '../components/InfoTooltip';
import { globalLoader } from '../App';
import { WhitelistSnapshotsCard } from '../components/WhitelistSnapshotsCard';
import { useDialog } from '../components/DialogContext';

function requestOutcome(endpoint: string, status: number) {
  if (status >= 500) return { label: 'Server error', className: 'bg-red-100 text-red-700' };
  if (status >= 200 && status < 300) return { label: 'OK', className: 'bg-emerald-100 text-emerald-700' };
  if (status >= 300 && status < 400) return { label: 'Redirect', className: 'bg-sky-100 text-sky-700' };
  if (status === 429) return { label: 'Rate limited', className: 'bg-indigo-100 text-indigo-700' };
  if (status === 401) return { label: 'Auth required', className: 'bg-slate-100 text-slate-700' };
  if (status === 403) return { label: 'Access denied', className: 'bg-slate-100 text-slate-700' };
  if (status === 404 && endpoint.includes('/app/assets/:missing')) {
    return { label: 'Stale UI asset', className: 'bg-amber-100 text-amber-700' };
  }
  if (status === 404) return { label: 'Not found', className: 'bg-slate-100 text-slate-700' };
  if (status === 405) return { label: 'Method rejected', className: 'bg-slate-100 text-slate-700' };
  if (status >= 400) return { label: 'Client rejected', className: 'bg-amber-100 text-amber-700' };
  return { label: 'Observed', className: 'bg-slate-100 text-slate-700' };
}

class ErrorBoundary extends React.Component<
  { children: React.ReactNode },
  { hasError: boolean; error: any }
> {
  constructor(props: any) {
    super(props);
    this.state = { hasError: false, error: null };
  }
  static getDerivedStateFromError(error: any) {
    return { hasError: true, error };
  }
  render() {
    if (this.state.hasError) {
      return (
        <div className="p-10 bg-red-100 text-red-900 m-10 rounded-xl z-50 relative">
          <h1 className="font-bold text-2xl mb-4">Error Rendering System Page</h1>
          <pre className="whitespace-pre-wrap break-words">{this.state.error?.toString()}</pre>
          <pre className="mt-4 text-xs opacity-70 whitespace-pre-wrap">{this.state.error?.stack}</pre>
        </div>
      );
    }
    return this.props.children;
  }
}

export function SystemPage() {
  return (
    <ErrorBoundary>
      <SystemPageContent />
    </ErrorBoundary>
  );
}

function SystemPageContent() {
  const canMutate = useCanMutate();
  const { data: statusData, error: statusErr } = useSWR<AgentStatus | { status: AgentStatus }>(
    '/v1/agent/status',
    apiFetch,
    { refreshInterval: 12000, keepPreviousData: true },
  );
  const { data: coreStatus, error: coreErr } = useSWR<CoreStatus>('/v1/status', apiFetch, {
    refreshInterval: 15000,
    keepPreviousData: true,
  });
  const { data: metricsData, error: metricsErr } = useSWR<MetricsResponse>('/metrics', apiFetch, {
    refreshInterval: 18000,
    keepPreviousData: true,
  });

  const [isClearing, setIsClearing] = useState(false);
  const { alert, confirm } = useDialog();

  const engineStatus = statusData ? ('status' in statusData ? statusData.status : statusData) : null;
  const agentResponse = statusData ? ('status' in statusData ? (statusData as any) : statusData) : null;
  const loading = !engineStatus && !coreStatus && !metricsData && !statusErr && !coreErr && !metricsErr;
  const errorObj = statusErr || coreErr || metricsErr;
  const error = errorObj ? errorObj.message || 'Failed to load system status' : null;

  const handleClearCache = async () => {
    if (!(await confirm('Are you sure you want to flush the system cache?'))) return;
    setIsClearing(true);
    globalLoader.show();
    try {
      await apiFetch('/v1/cache/flush', { method: 'POST' });
      await alert({ message: 'Whitelist reloaded and analysis caches flushed.', type: 'success' });
    } catch (err: any) {
      await alert({ message: `Error flushing cache: ${err.message}`, type: 'error' });
    } finally {
      setIsClearing(false);
      globalLoader.hide();
    }
  };

  const handleDownloadLogs = () => {
    window.open('/v1/logs/export', '_blank');
  };

  if (loading) {
    return (
      <div className="space-y-8 max-w-7xl mx-auto p-4 lg:p-8 pb-32" aria-busy="true">
        <div className="h-10 w-64 rounded-xl bg-slate-200/70 animate-pulse" />
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-6">
          {[0, 1, 2, 3, 4, 5].map((i) => (
            <div key={i} className="h-44 rounded-3xl bg-slate-200/60 animate-pulse" />
          ))}
        </div>
      </div>
    );
  }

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
            Infrastructure & Core
          </div>
          <div className="flex items-center gap-2.5">
            <HardDrive size={24} className="text-sky-500" />
            <h1 className="text-3xl font-bold text-slate-900 tracking-tight leading-none">System</h1>
            <InfoTooltip content="System status, logs, and cache management." />
          </div>
        </div>
      </motion.div>

      {error && (
        <motion.div
          initial={{ opacity: 0, y: -10 }}
          animate={{ opacity: 1, y: 0 }}
          className="p-4 bg-red-50 text-red-600 rounded-2xl border border-red-100 flex items-center gap-3"
        >
          <AlertCircle size={20} />
          <span className="font-medium">{error}</span>
        </motion.div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 sm:gap-6 items-stretch">
        {/* Status Card */}
        <motion.section
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.3, delay: 0.05, ease: 'easeOut' }}
          className="bg-white/60 backdrop-blur-xl border border-white/80 rounded-3xl p-4 sm:p-6 shadow-sm relative overflow-hidden flex flex-col h-full"
        >
          <div className="absolute top-0 right-0 w-64 h-64 bg-blue-100/30 rounded-full blur-3xl -z-10 -translate-y-1/2 translate-x-1/2"></div>

          <div className="flex items-center gap-3 mb-6 relative z-10">
            <div className="p-2.5 bg-blue-100/80 text-blue-600 rounded-xl">
              <Activity size={20} />
            </div>
            <div>
              <h2 className="text-lg font-bold text-slate-900">System Health</h2>
              <p className="hidden sm:block text-sm text-slate-500">Real-time resource utilization</p>
            </div>
          </div>

          <div className="space-y-4 relative z-10">
            <div className="p-4 rounded-2xl bg-white border border-slate-100 shadow-sm">
              <div className="flex items-center gap-2 text-slate-500 text-sm font-semibold mb-3">
                <Cpu size={16} className="text-sky-500" /> Processing Engine
              </div>
              <div className="flex justify-between items-center text-sm mb-2">
                <span className="text-slate-500">Engine Status</span>
                {engineStatus?.enabled ? (
                  <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-lg bg-emerald-50 text-emerald-700 font-medium border border-emerald-100">
                    <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />
                    Active
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-lg bg-slate-100 text-slate-700 font-medium border border-slate-200">
                    Disabled
                  </span>
                )}
              </div>
              <div className="flex justify-between items-center text-sm">
                <span className="text-slate-500">Active Tasks</span>
                <span className="font-medium text-slate-900">
                  {(engineStatus?.tasks || []).filter((t: any) => t.state === 'running').length} Running
                </span>
              </div>
            </div>

            <div className="p-4 rounded-2xl bg-white border border-slate-100 shadow-sm">
              <div className="flex items-center gap-2 text-slate-500 text-sm font-semibold mb-3">
                <Database size={16} className="text-indigo-500" /> Database & Storage
              </div>
              <div className="space-y-2 text-sm">
                <div className="flex justify-between">
                  <span className="text-slate-500">Database</span>
                  <span className="font-medium text-slate-900">
                    {(agentResponse?.database_stats?.file_size_mb || 0).toFixed(2)} MB
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">Disk Free</span>
                  <span className="font-medium text-slate-900">
                    {(agentResponse?.database_stats?.disk_free_gb || 0).toFixed(2)} GB
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">Retention</span>
                  <span className="font-medium text-slate-900">
                    {agentResponse?.telemetry_retention_days || 30} Days
                  </span>
                </div>
              </div>
            </div>
          </div>
        </motion.section>

        {/* Core Infrastructure Card - Moved under System Health */}
        <motion.section
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.3, delay: 0.1, ease: 'easeOut' }}
          className="bg-white/60 backdrop-blur-xl border border-white/80 rounded-3xl p-4 sm:p-6 shadow-sm relative overflow-hidden flex flex-col h-full"
        >
          <div className="absolute top-0 left-0 w-64 h-64 bg-indigo-100/30 rounded-full blur-3xl -z-10 -translate-y-1/2 -translate-x-1/2"></div>

          <div className="flex items-center gap-3 mb-6 relative z-10">
            <div className="p-2.5 bg-indigo-100/80 text-indigo-600 rounded-xl">
              <Server size={20} />
            </div>
            <div>
              <h2 className="text-lg font-bold text-slate-900">Core Services</h2>
              <p className="hidden sm:block text-sm text-slate-500">Backend API & integrations</p>
            </div>
          </div>

          <div className="space-y-4 relative z-10">
            <div className="p-4 rounded-2xl bg-white border border-slate-100 shadow-sm space-y-4 h-max">
              <div className="flex justify-between items-center text-sm">
                <span className="text-slate-500">Mode</span>
                <span className="font-medium text-slate-900 uppercase text-xs tracking-wider bg-slate-100 px-2 py-0.5 rounded-md">
                  {coreStatus?.mode || 'API'}
                </span>
              </div>
              <div className="flex justify-between items-center text-sm">
                <span className="text-slate-500">Environment</span>
                <span className="font-medium text-slate-900">
                  {coreStatus?.deployment_tier || 'Production'}
                </span>
              </div>
            </div>

            <div className="p-4 rounded-2xl bg-white border border-slate-100 shadow-sm space-y-4">
              <div className="flex justify-between items-center text-sm">
                <div className="flex items-center gap-2 text-slate-500">
                  <Database size={15} /> Redis Cache
                </div>
                {coreStatus?.redis?.status === 'ok' ? (
                  <span className="flex items-center gap-1 text-emerald-600 font-medium text-xs">
                    <CheckCircle2 size={14} /> OK
                  </span>
                ) : coreStatus?.redis?.status === 'disabled' ? (
                  <span className="flex items-center gap-1 text-slate-400 font-medium text-xs">
                    <XCircle size={14} /> Off
                  </span>
                ) : (
                  <span className="flex items-center gap-1 text-red-500 font-medium text-xs">
                    <XCircle size={14} /> ERR
                  </span>
                )}
              </div>
              <div className="flex justify-between items-center text-sm">
                <div className="flex items-center gap-2 text-slate-500">
                  <Globe size={15} /> Threat Feeds
                </div>
                {coreStatus?.feed_sync?.status === 'ok' ? (
                  <span className="flex items-center gap-1 text-emerald-600 font-medium text-xs">
                    <CheckCircle2 size={14} /> Synced
                  </span>
                ) : coreStatus?.feed_sync?.status === 'disabled' ? (
                  <span className="flex items-center gap-1 text-slate-400 font-medium text-xs">
                    <XCircle size={14} /> Disabled
                  </span>
                ) : coreStatus?.feed_sync?.status === 'missing' ||
                  coreStatus?.feed_sync?.status === 'unavailable' ? (
                  <span className="flex items-center gap-1 text-red-500 font-medium text-xs">
                    <XCircle size={14} />{' '}
                    {coreStatus.feed_sync.status === 'missing' ? 'Missing' : 'Unavailable'}
                  </span>
                ) : (
                  <span className="flex items-center gap-1 text-amber-500 font-medium text-xs">
                    <AlertCircle size={14} />{' '}
                    {coreStatus?.feed_sync?.status === 'stale' ? 'Stale' : 'Syncing'}
                  </span>
                )}
              </div>
              <div className="flex justify-between items-center text-sm">
                <div className="flex items-center gap-2 text-slate-500">
                  <ShieldAlert size={15} /> Adblock Engine
                </div>
                {coreStatus?.adblock?.enabled ? (
                  <span className="flex items-center gap-1 text-emerald-600 font-medium text-xs">
                    <CheckCircle2 size={14} /> Active
                  </span>
                ) : (
                  <span className="flex items-center gap-1 text-slate-400 font-medium text-xs">
                    <XCircle size={14} /> Off
                  </span>
                )}
              </div>
            </div>
          </div>
        </motion.section>

        {/* Management Card */}
        <motion.section
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.3, delay: 0.1, ease: 'easeOut' }}
          className="bg-transparent border border-black/5 rounded-3xl p-4 sm:p-6 shadow-sm relative overflow-hidden flex flex-col h-full"
        >
          <div className="flex items-center gap-3 mb-6">
            <div className="p-2.5 bg-purple-100/80 text-purple-600 rounded-xl">
              <Archive size={20} />
            </div>
            <div>
              <h2 className="text-lg font-bold text-slate-900">Cache Management</h2>
              <p className="hidden sm:block text-sm text-slate-500">In-memory bloom filters & threat data</p>
            </div>
          </div>

          <div className="p-4 rounded-2xl bg-white border border-slate-100 shadow-sm mb-4">
            <div className="space-y-2 text-sm">
              <div className="flex justify-between">
                <span className="text-slate-500">Loaded Domains</span>
                <span className="font-medium text-slate-900">
                  {(agentResponse?.whitelist_stats?.loaded_domains || 0).toLocaleString()}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-500">Hash Functions</span>
                <span className="font-medium text-slate-900">
                  {agentResponse?.whitelist_stats?.bloom_hashes || 0}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-500">Bloom Filter Bits</span>
                <span className="font-medium text-slate-900">
                  {(agentResponse?.whitelist_stats?.bloom_bits || 0).toLocaleString()}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-500">RAM</span>
                <span className="font-medium text-slate-900">
                  {(agentResponse?.whitelist_stats?.bloom_size_ram_kb || 0).toFixed(2)} KB
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-500">FPR</span>
                <span className="font-medium text-slate-900">
                  {((agentResponse?.whitelist_stats?.fpr || 0) * 100).toFixed(4)}%
                </span>
              </div>
            </div>
          </div>

          <motion.button
            whileHover={{ scale: 1.02 }}
            whileTap={{ scale: 0.98 }}
            onClick={handleClearCache}
            disabled={isClearing || !canMutate}
            title={canMutate ? 'Flush the cached decisions' : READ_ONLY_HINT}
            className="w-full mt-auto flex items-center justify-center gap-2 py-2.5 px-4 bg-slate-900 hover:bg-slate-800 text-white rounded-xl font-medium transition-colors shadow-sm disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <RefreshCw size={18} className={isClearing ? 'animate-spin' : ''} />
            {isClearing ? 'Flushing Cache...' : 'Flush Cache'}
          </motion.button>
        </motion.section>

        <motion.section
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.3, delay: 0.15, ease: 'easeOut' }}
          className="bg-transparent border border-black/5 rounded-3xl p-4 sm:p-6 shadow-sm relative overflow-hidden lg:col-start-3"
        >
          <div className="flex items-center gap-3 mb-6">
            <div className="p-2.5 bg-orange-100/80 text-orange-600 rounded-xl">
              <FileText size={20} />
            </div>
            <div>
              <h2 className="text-lg font-bold text-slate-900">System Logs</h2>
              <p className="hidden sm:block text-sm text-slate-500">Diagnostic logs, last 7 days</p>
            </div>
          </div>

          <div className="hidden sm:block text-sm text-slate-600 mb-6 bg-orange-50/50 p-4 rounded-2xl border border-orange-100/50">
            Last 7 days of diagnostic logs.
          </div>

          <motion.button
            whileHover={{ scale: 1.02 }}
            whileTap={{ scale: 0.98 }}
            onClick={handleDownloadLogs}
            disabled={!canMutate}
            title={canMutate ? 'Download the diagnostic logs' : READ_ONLY_HINT}
            className="w-full flex items-center justify-center gap-2 py-2.5 px-4 bg-white border border-slate-200 hover:border-slate-300 text-slate-700 hover:text-slate-900 rounded-xl font-medium transition-[color,background-color,border-color,box-shadow,transform,opacity] shadow-sm disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <Download size={18} />
            Download Logs
          </motion.button>
        </motion.section>
      </div>

      {/* Request Metrics Panel */}
      <motion.section
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.3, delay: 0.25, ease: 'easeOut' }}
        className="bg-white/60 backdrop-blur-xl border border-white/80 rounded-3xl p-4 sm:p-6 shadow-sm relative overflow-hidden flex flex-col mt-6"
      >
        <div className="flex items-center gap-3 mb-6 relative z-10">
          <div className="p-2.5 bg-rose-100/80 text-rose-600 rounded-xl">
            <BarChart2 size={20} />
          </div>
          <div>
            <h2 className="text-lg font-bold text-slate-900">Request Metrics</h2>
            <p className="hidden sm:block text-sm text-slate-500">API endpoint performance and latency</p>
          </div>
        </div>

        <div className="overflow-x-auto relative z-10">
          <table className="w-full min-w-[640px] text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-200 whitespace-nowrap">
                <th className="pb-3 pr-4 font-semibold text-slate-500">ENDPOINT</th>
                <th className="pb-3 pr-4 font-semibold text-slate-500">REQUESTS</th>
                <th className="pb-3 pr-4 font-semibold text-slate-500">AVG LATENCY</th>
                <th className="pb-3 pr-4 font-semibold text-slate-500">MAX LATENCY</th>
                <th className="pb-3 font-semibold text-slate-500 text-right">OUTCOME</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {!metricsData?.metrics?.request_summary ||
              Object.entries(metricsData.metrics.request_summary).length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-4 text-slate-500 italic text-center">
                    Metrics unavailable.
                  </td>
                </tr>
              ) : (
                Object.entries(metricsData.metrics.request_summary).map(([endpoint, metric]) => {
                  const avgLatency =
                    metric.count > 0 ? (metric.total_duration_ms / metric.count).toFixed(2) : '0.00';
                  const outcome = requestOutcome(endpoint, metric.last_status);
                  return (
                    <tr
                      key={endpoint}
                      className="group hover:bg-slate-50/50 transition-colors whitespace-nowrap"
                    >
                      <td className="py-3 pr-4 font-medium text-slate-700">{endpoint}</td>
                      <td className="py-3 px-4 text-slate-600">{metric.count.toLocaleString()}</td>
                      <td className="py-3 px-4 text-slate-600">{avgLatency} ms</td>
                      <td className="py-3 px-4 text-slate-600">{metric.max_duration_ms} ms</td>
                      <td className="py-3 pl-4 text-right">
                        <span
                          className={`inline-flex px-2 py-0.5 rounded text-xs font-medium ${outcome.className}`}
                          title={`HTTP ${metric.last_status}`}
                        >
                          {metric.last_status} · {outcome.label}
                        </span>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </motion.section>

      <WhitelistSnapshotsCard />
    </motion.div>
  );
}
