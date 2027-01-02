import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { AlertCircle, Info, CheckCircle2 } from 'lucide-react';

interface DialogOptions {
  title?: string;
  message: string;
  type?: 'info' | 'error' | 'success' | 'warning';
  confirmText?: string;
  cancelText?: string;
}

interface DialogContextType {
  alert: (options: string | DialogOptions) => Promise<void>;
  confirm: (options: string | DialogOptions) => Promise<boolean>;
}

const DialogContext = createContext<DialogContextType | null>(null);

export function useDialog() {
  const context = useContext(DialogContext);
  if (!context) {
    throw new Error('useDialog must be used within a DialogProvider');
  }
  return context;
}

export function DialogProvider({ children }: { children: ReactNode }) {
  const [isOpen, setIsOpen] = useState(false);
  const [config, setConfig] = useState<DialogOptions & { isConfirm: boolean; resolve: (value: any) => void }>(
    {
      message: '',
      isConfirm: false,
      resolve: () => {},
    },
  );

  const panelRef = useRef<HTMLDivElement | null>(null);
  const openerRef = useRef<HTMLElement | null>(null);

  const showDialog = useCallback((options: string | DialogOptions, isConfirm: boolean) => {
    // Capture the invoker before the overlay mounts so focus can return to
    // it on close instead of dropping to <body> (WCAG 2.4.3), mirroring
    // GroupModal's focus lifecycle.
    openerRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    return new Promise<any>((resolve) => {
      const opts = typeof options === 'string' ? { message: options } : options;
      setConfig({
        title: isConfirm ? 'Confirm' : 'Alert',
        type: isConfirm ? 'warning' : 'info',
        confirmText: 'OK',
        cancelText: 'Cancel',
        ...opts,
        isConfirm,
        resolve,
      });
      setIsOpen(true);
    });
  }, []);

  const alert = useCallback((options: string | DialogOptions) => showDialog(options, false), [showDialog]);
  const confirm = useCallback((options: string | DialogOptions) => showDialog(options, true), [showDialog]);

  const resolveRef = useRef(config.resolve);
  resolveRef.current = config.resolve;

  const restoreOpenerFocus = useCallback(() => {
    const opener = openerRef.current;
    openerRef.current = null;
    if (opener && document.contains(opener)) {
      queueMicrotask(() => opener.focus());
    }
  }, []);

  const handleConfirm = useCallback(() => {
    setIsOpen(false);
    resolveRef.current(true);
    restoreOpenerFocus();
  }, [restoreOpenerFocus]);

  const handleCancel = useCallback(() => {
    setIsOpen(false);
    resolveRef.current(false);
    restoreOpenerFocus();
  }, [restoreOpenerFocus]);

  // While open: focus the first button (Cancel for confirms — the safe
  // default for destructive actions — OK for alerts), trap Tab inside the
  // panel, and treat Escape as Cancel.
  useEffect(() => {
    if (!isOpen) return;
    const panel = panelRef.current;
    panel?.querySelector<HTMLElement>('button')?.focus();

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        handleCancel();
        return;
      }
      if (e.key !== 'Tab' || !panelRef.current) return;
      const focusables = Array.from(
        panelRef.current.querySelectorAll<HTMLElement>(
          'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ),
      ).filter((el) => el.offsetParent !== null || el === document.activeElement);
      if (focusables.length === 0) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [isOpen, handleCancel]);

  const contextValue = useMemo<DialogContextType>(() => ({ alert, confirm }), [alert, confirm]);

  const getIcon = () => {
    switch (config.type) {
      case 'error':
        return <AlertCircle className="text-rose-500 w-7 h-7 drop-shadow-sm" />;
      case 'success':
        return <CheckCircle2 className="text-emerald-500 w-7 h-7 drop-shadow-sm" />;
      case 'warning':
        return <AlertCircle className="text-amber-500 w-7 h-7 drop-shadow-sm" />;
      case 'info':
      default:
        return <Info className="text-sky-500 w-7 h-7 drop-shadow-sm" />;
    }
  };

  const getIconBg = () => {
    switch (config.type) {
      case 'error':
        return 'bg-rose-100/80 border-rose-200/60 shadow-rose-500/20';
      case 'success':
        return 'bg-emerald-100/80 border-emerald-200/60 shadow-emerald-500/20';
      case 'warning':
        return 'bg-amber-100/80 border-amber-200/60 shadow-amber-500/20';
      case 'info':
      default:
        return 'bg-sky-100/80 border-sky-200/60 shadow-sky-500/20';
    }
  };

  return (
    <DialogContext.Provider value={contextValue}>
      {children}
      <AnimatePresence>
        {isOpen && (
          <div className="fixed inset-0 z-[999] flex items-center justify-center p-4">
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.25 }}
              className="absolute inset-0 bg-slate-900/20 [backdrop-filter:blur(8px)]"
              onClick={handleCancel}
            />
            <motion.div
              ref={panelRef}
              role="dialog"
              aria-modal="true"
              aria-labelledby="dialog-title"
              aria-describedby="dialog-message"
              initial={{ opacity: 0, scale: 0.95, y: 20 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.95, y: 10 }}
              transition={{ type: 'spring', stiffness: 400, damping: 30 }}
              className="relative w-full max-w-md bg-white/70 backdrop-blur-2xl border border-white/80 rounded-[32px] shadow-[0_20px_40px_-15px_rgba(0,0,0,0.1)] overflow-hidden flex flex-col"
            >
              {/* Decorative top gradient */}
              <div className="absolute top-0 inset-x-0 h-32 bg-gradient-to-b from-white/60 to-transparent pointer-events-none" />

              <div className="p-5 sm:p-8 pb-5 sm:pb-6 relative z-10">
                <div className="flex flex-col items-center text-center gap-4">
                  <motion.div
                    initial={{ scale: 0.8, opacity: 0 }}
                    animate={{ scale: 1, opacity: 1 }}
                    transition={{ delay: 0.1, type: 'spring', stiffness: 300, damping: 20 }}
                    className={`p-4 rounded-2xl border shadow-lg ${getIconBg()} flex items-center justify-center`}
                  >
                    {getIcon()}
                  </motion.div>
                  <div className="space-y-2">
                    <h3 id="dialog-title" className="text-xl font-bold text-slate-900 tracking-tight">
                      {config.title}
                    </h3>
                    <p id="dialog-message" className="text-[15px] text-slate-600 leading-relaxed font-medium">
                      {config.message}
                    </p>
                  </div>
                </div>
              </div>

              <div className="px-4 py-4 sm:px-8 sm:py-6 bg-slate-50/50 border-t border-slate-100/50 flex justify-center gap-3 relative z-10">
                {config.isConfirm && (
                  <motion.button
                    whileHover={{ scale: 1.02 }}
                    whileTap={{ scale: 0.97 }}
                    onClick={handleCancel}
                    className="min-h-[44px] px-6 py-2.5 text-sm font-semibold text-slate-700 bg-white/80 border border-slate-200/80 rounded-2xl hover:bg-slate-100 hover:text-slate-900 transition-[color,background-color,border-color,box-shadow,transform,opacity] shadow-sm"
                  >
                    {config.cancelText}
                  </motion.button>
                )}
                <motion.button
                  whileHover={{ scale: 1.02 }}
                  whileTap={{ scale: 0.97 }}
                  onClick={handleConfirm}
                  className={`min-h-[44px] px-6 py-2.5 text-sm font-semibold text-white rounded-2xl transition-[color,background-color,border-color,box-shadow,transform,opacity] shadow-md ${
                    config.type === 'error'
                      ? 'bg-rose-600 hover:bg-rose-700 shadow-rose-600/20'
                      : config.type === 'warning'
                        ? 'bg-amber-500 hover:bg-amber-600 shadow-amber-500/20'
                        : 'bg-slate-900 hover:bg-slate-800 shadow-slate-900/20'
                  }`}
                >
                  {config.confirmText}
                </motion.button>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>
    </DialogContext.Provider>
  );
}
