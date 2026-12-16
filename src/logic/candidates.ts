import { TOP_PASSWORDS } from '../data/passwords';

export type CandidateBuckets = {
  popular: string[];
  ssidBased: string[];
  patterns: string[];
  random: string[];
};

const YEARS = Array.from({ length: 13 }, (_, i) => String(2015 + i));

const KEYBOARD = [
  'qwertyuiop', 'asdfghjkl', 'zxcvbnm', 'qwerty', 'asdfgh', 'zxcvbn',
  '1qaz2wsx', 'qazwsx', 'zaq12wsx', 'qwertyui', 'asdfghjkl;',
];

const SUFFIXES = ['', '1', '12', '123', '1234', '12345', '!', '!1', '01', '00', '007', '2024', '2025', '2026'];

/**
 * Строит набор кандидатов под конкретный SSID.
 * Порядок: самые популярные -> вариации от SSID -> типовые паттерны -> случайные.
 */
export function generateCandidates(ssid: string, options?: {
  includePopular?: boolean;
  includeSsid?: boolean;
  includePatterns?: boolean;
  randomCount?: number;
  maxPerBucket?: number;
  seed?: number;
}): CandidateBuckets {
  const {
    includePopular = true,
    includeSsid = true,
    includePatterns = true,
    randomCount = 50000,
    maxPerBucket = 200000,
    seed = 1337,
  } = options ?? {};

  const cleanSsid = (ssid || '').trim();
  const lower = cleanSsid.toLowerCase();
  const compact = lower.replace(/[^a-z0-9]/g, '');

  const popular = includePopular ? TOP_PASSWORDS.slice(0, maxPerBucket) : [];

  // --- вариации от SSID ---
  const ssidBased: string[] = [];
  const bases = [cleanSsid, lower, compact].filter(Boolean);
  for (const base of bases) {
    for (const suffix of SUFFIXES) {
      ssidBased.push(base + suffix);
      ssidBased.push(suffix + base);
    }
    for (const year of YEARS) {
      ssidBased.push(base + year);
      ssidBased.push(year + base);
    }
    for (const word of ['wifi', 'WiFi', 'password', 'parol', 'admin', 'internet', 'net', 'key']) {
      ssidBased.push(base + word);
      ssidBased.push(word + base);
    }
    // цифры 0..999
    for (let i = 0; i < 1000; i++) {
      ssidBased.push(base + i);
    }
  }
  // типичные «слова» вокруг SSID
  if (compact) {
    ssidBased.push(compact + '123456');
    ssidBased.push(compact + '12345');
    ssidBased.push('wifi' + compact);
    ssidBased.push(compact + 'wifi');
  }

  // --- типовые паттерны ---
  const patterns: string[] = [];
  if (includePatterns) {
    for (let i = 0; i < 10000; i++) {
      patterns.push(String(i).padStart(4, '0'));
    }
    for (const key of KEYBOARD) {
      patterns.push(key);
      patterns.push(key + '123');
      patterns.push(key.toUpperCase());
    }
    for (let i = 0; i < 1000; i++) {
      patterns.push(String(i).padStart(3, '0'));
      patterns.push(String(i).padStart(5, '0'));
    }
    patterns.push('password', 'password1', 'qwerty123', 'abc123', '111111', '000000',
      '123456', '12345678', '123456789', '1234567890', '987654321', 'qazwsx', 'letmein');
  }

  // --- случайные комбинации ---
  const random = includePatterns ? randomCandidates(randomCount, seed) : [];

  const dedupe = (arr: string[]) => {
    const seen = new Set<string>();
    const out: string[] = [];
    for (const item of arr) {
      if (!item || item.length < 3 || item.length > 32) continue;
      if (seen.has(item)) continue;
      seen.add(item);
      out.push(item);
      if (out.length >= maxPerBucket) break;
    }
    return out;
  };

  return {
    popular: dedupe(popular),
    ssidBased: includeSsid ? dedupe(ssidBased) : [],
    patterns: dedupe(patterns),
    random: dedupe(random),
  };
}

/** Псевдослучайные комбинации (детерминированный LCG — одинаково при одном seed). */
export function randomCandidates(count: number, seed = 1337): string[] {
  let state = seed >>> 0;
  const next = () => {
    state = (state * 1664525 + 1013904223) >>> 0;
    return state;
  };
  const lower = 'abcdefghijklmnopqrstuvwxyz';
  const digits = '0123456789';
  const all = lower + digits + lower.toUpperCase() + '!@#$%&*';
  const out: string[] = [];
  for (let i = 0; i < count; i++) {
    const len = 6 + (next() % 4);           // 6..9 символов
    let s = '';
    for (let j = 0; j < len; j++) {
      const r = next() % 100;
      if (r < 55) s += lower[next() % lower.length];
      else if (r < 85) s += digits[next() % digits.length];
      else s += all[next() % all.length];
    }
    out.push(s);
  }
  return out;
}

/** Сводит бакеты в единый упорядоченный список. */
export function flatten(buckets: CandidateBuckets, order: ('popular' | 'ssidBased' | 'patterns' | 'random')[]): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const key of order) {
    for (const item of buckets[key]) {
      if (seen.has(item)) continue;
      seen.add(item);
      out.push(item);
    }
  }
  return out;
}
