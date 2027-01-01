import type { InitWatchStatus } from './types';

export interface InitPollerOptions {
  poll: (attempt: number) => Promise<InitWatchStatus>;
  intervalMs?: number;
  maxAttempts?: number;
  onUpdate: (status: InitWatchStatus) => void;
}

export interface InitPoller {
  start: () => void;
  stop: () => void;
  triggerNow: () => void;
}

/**
 * 串行初始化轮询器：
 * - 上一次 poll 彻底结束后才预约下一次 setTimeout，绝不并发叠包；
 * - 遇到 ready === true、达到 maxAttempts 或调用 stop() 后立即停止。
 */
export function createInitPoller({
  poll,
  intervalMs = 6000,
  maxAttempts = 300,
  onUpdate,
}: InitPollerOptions): InitPoller {
  let stopped = false;
  let inFlight = false;
  let ready = false;
  let attempts = 0;
  let timer: ReturnType<typeof setTimeout> | null = null;

  function clearTimer() {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
  }

  async function runOnce() {
    if (stopped || inFlight || ready || attempts >= maxAttempts) {
      return;
    }
    inFlight = true;
    attempts += 1;
    const currentAttempt = attempts;

    try {
      const st = await poll(currentAttempt);
      if (stopped) return;
      onUpdate(st);
      if (st.ready) {
        ready = true;
        return;
      }
    } catch (e) {
      if (stopped) return;
      onUpdate({
        ready: false,
        attempts: currentAttempt,
        message: String(e),
      });
    } finally {
      inFlight = false;
      if (!stopped && !ready && attempts < maxAttempts) {
        clearTimer();
        timer = setTimeout(() => {
          timer = null;
          void runOnce();
        }, intervalMs);
      }
    }
  }

  return {
    start() {
      if (stopped || inFlight || ready || timer !== null) return;
      void runOnce();
    },
    stop() {
      stopped = true;
      clearTimer();
    },
    triggerNow() {
      if (stopped || inFlight || ready) return;
      clearTimer();
      void runOnce();
    },
  };
}
