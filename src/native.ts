import { requireNativeModule } from 'expo-modules-core';
import * as Clipboard from 'expo-clipboard';
import * as Network from 'expo-network';
import { checkPmkidJs } from './crypto-js';

export type NearbyNetwork = {
  ssid: string;
  rssi: number;        // 0..1
  secure: boolean;
  bssid?: string;
};

export type CurrentNetwork = {
  ssid?: string;
  bssid?: string;
  rssi?: number;
};

export type StepResult = {
  done: boolean;
  candidate?: string;
  found: string | null;
  tested: number;
  index: number;
};

export type SessionInfo = {
  sessionId: string;
  total: number;
  ssid?: string;
  bssid?: string;
  apMac?: string;
  staMac?: string;
};

export type PcapInfo = {
  apMac: string;
  staMac: string;
  anonce: string;
  snonce: string;
  mic: string;
  descriptorType: number;
};

type WifiPrizNative = {
  getNearbyNetworksAsync(): Promise<NearbyNetwork[]>;
  getCurrentNetworkAsync(): Promise<CurrentNetwork | null>;
  copyToClipboardAsync(text: string): Promise<boolean>;
  createSessionAsync(
    mode: 'pmkid' | 'pcap',
    ssid: string,
    pmkidHex: string,
    bssidHex: string,
    filePath: string,
    candidates: string[]
  ): Promise<SessionInfo>;
  stepSessionAsync(sessionId: string): Promise<StepResult>;
  cancelSessionAsync(sessionId: string): Promise<boolean>;
  inspectPcapAsync(filePath: string): Promise<PcapInfo | null>;
  pickPcapAsync(): Promise<string | null>;
};

// ---------- нативный модуль (реальная сборка) ----------

let native: WifiPrizNative | null = null;
try {
  native = requireNativeModule<WifiPrizNative>('WifiPriz');
} catch {
  native = null;
}

/** true, если приложение собрано с нативным модулем (Swift/CommonCrypto). */
export const HAS_NATIVE = native !== null;

// ---------- JS-фолбэк (запуск в Expo Go) ----------

type JsSession = {
  candidates: string[];
  index: number;
  tested: number;
  ssid: string;
  pmkidHex: string;
  bssidHex: string;
  found: string | null;
};

const jsSessions = new Map<string, JsSession>();

/** SSID текущей сети. В SDK 58 expo-network не отдаёт SSID — читаем безопасно. */
async function getSsid(): Promise<string | null> {
  const anyNet = Network as any;
  if (typeof anyNet?.getSSIDAsync === 'function') {
    const ssid = await anyNet.getSSIDAsync();
    return typeof ssid === 'string' ? ssid : null;
  }
  return null;
}

const jsFallback: WifiPrizNative = {
  async getNearbyNetworksAsync(): Promise<NearbyNetwork[]> {
    // Expo Go не даёт доступ к списку сетей: только текущая.
    try {
      const ssid = await getSsid();
      if (!ssid) return [];
      return [{ ssid, rssi: 0.6, secure: true }];
    } catch {
      return [];
    }
  },

  async getCurrentNetworkAsync(): Promise<CurrentNetwork | null> {
    try {
      const ssid = await getSsid();
      if (!ssid) return null;
      return { ssid, rssi: -50 };
    } catch {
      return null;
    }
  },

  async copyToClipboardAsync(text: string): Promise<boolean> {
    await Clipboard.setStringAsync(text);
    return true;
  },

  async createSessionAsync(
    mode: 'pmkid' | 'pcap',
    ssid: string,
    pmkidHex: string,
    bssidHex: string,
    _filePath: string,
    candidates: string[]
  ): Promise<SessionInfo> {
    const id = `js-${Date.now()}-${Math.floor(Math.random() * 1e6)}`;
    jsSessions.set(id, {
      candidates, index: 0, tested: 0, ssid, pmkidHex, bssidHex, found: null,
    });
    return { sessionId: id, total: candidates.length, ssid };
  },

  async stepSessionAsync(sessionId: string): Promise<StepResult> {
    const s = jsSessions.get(sessionId);
    if (!s) throw new Error('Сессия не найдена');
    if (s.found || s.index >= s.candidates.length) {
      return { done: true, found: s.found, tested: s.tested, index: s.index };
    }
    const candidate = s.candidates[s.index];
    s.index += 1;
    let hit = false;
    try {
      hit = checkPmkidJs(candidate, s.ssid, s.pmkidHex, s.bssidHex);
    } catch {
      hit = false;
    }
    if (hit) {
      s.found = candidate;
      return { done: false, candidate, found: candidate, tested: s.tested, index: s.index };
    }
    s.tested += 1;
    return { done: false, candidate, found: null, tested: s.tested, index: s.index };
  },

  async cancelSessionAsync(sessionId: string): Promise<boolean> {
    jsSessions.delete(sessionId);
    return true;
  },

  async inspectPcapAsync(): Promise<PcapInfo | null> {
    return null;
  },

  async pickPcapAsync(): Promise<string | null> {
    return null;
  },
};

export default (native ?? jsFallback) as WifiPrizNative;
