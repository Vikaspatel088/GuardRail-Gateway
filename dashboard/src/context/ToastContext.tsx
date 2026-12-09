import React, { createContext, useCallback, useContext, useRef, useState } from 'react';
import { CheckCircle2, AlertTriangle, Info, X } from 'lucide-react';

export type ToastVariant = 'success' | 'warning' | 'info' | 'error';

export interface ToastItem {
  id: number;
  message: string;
  variant: ToastVariant;
}

interface ToastContextType {
  notify: (message: string, variant?: ToastVariant) => void;
}

const ToastContext = createContext<ToastContextType>({
  notify: () => {},
});

export const ToastProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const idRef = useRef(1);

  const dismiss = useCallback((id: number) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const notify = useCallback(
    (message: string, variant: ToastVariant = 'success') => {
      const id = idRef.current++;
      setToasts((prev) => [...prev.slice(-3), { id, message, variant }]);
      window.setTimeout(() => dismiss(id), 3500);
    },
    [dismiss]
  );

  return (
    <ToastContext.Provider value={{ notify }}>
      {children}
      <div
        aria-live="polite"
        aria-label="Notifications"
        className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 max-w-sm w-full pointer-events-none px-4 sm:px-0"
      >
        {toasts.map((toast) => {
          const borderAccent =
            toast.variant === 'error'
              ? 'border-l-danger'
              : toast.variant === 'warning'
              ? 'border-l-amber-400'
              : toast.variant === 'info'
              ? 'border-l-copper'
              : 'border-l-sage';
          const Icon =
            toast.variant === 'error' || toast.variant === 'warning'
              ? AlertTriangle
              : toast.variant === 'info'
              ? Info
              : CheckCircle2;
          const iconTone =
            toast.variant === 'error'
              ? 'text-danger'
              : toast.variant === 'warning'
              ? 'text-amber-400'
              : toast.variant === 'info'
              ? 'text-copper'
              : 'text-sage';

          return (
            <div
              key={toast.id}
              role="status"
              className={`pointer-events-auto flex items-center justify-between gap-3 bg-elevated border border-hairline border-l-4 ${borderAccent} rounded-md px-3.5 py-2.5 shadow-lg text-xs text-ink`}
            >
              <div className="flex items-center gap-2.5 min-w-0">
                <Icon className={`w-4 h-4 shrink-0 ${iconTone}`} />
                <span className="truncate">{toast.message}</span>
              </div>
              <button
                type="button"
                onClick={() => dismiss(toast.id)}
                aria-label="Dismiss notification"
                className="text-muted hover:text-ink p-0.5 rounded"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          );
        })}
      </div>
    </ToastContext.Provider>
  );
};

export const useToast = () => useContext(ToastContext);
