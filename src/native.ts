import { requireNativeModule } from 'expo-modules-core';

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

export default requireNativeModule<WifiPrizNative>('WifiPriz');
