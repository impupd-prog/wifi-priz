import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ActivityIndicator,
  Linking,
  Pressable,
  ScrollView,
  StyleSheet,
  Switch,
  Text,
  TextInput,
  View,
} from 'react-native';
import { StatusBar } from 'expo-status-bar';

import WifiPriz, { CurrentNetwork, HAS_NATIVE, NearbyNetwork, PcapInfo } from './src/native';
import { flatten, generateCandidates, CandidateBuckets } from './src/logic/candidates';
import Ticker, { TickerHandle } from './src/ui/Ticker';

type Tab = 'scan' | 'live' | 'crack' | 'log';

const C = {
  bg: '#070b12',
  card: '#0e141f',
  card2: '#121a28',
  border: '#1e2a3d',
  text: '#e6edf3',
  dim: '#7c8ca5',
  accent: '#7aa2ff',
  green: '#3ddc84',
  red: '#ff6b7a',
  mono: 'Menlo',
};

const delay = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

export default function App() {
  const [tab, setTab] = useState<Tab>('scan');

  // --- сеть ---
  const [networks, setNetworks] = useState<NearbyNetwork[]>([]);
  const [current, setCurrent] = useState<CurrentNetwork | null>(null);
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);

  // --- цель ---
  const [target, setTarget] = useState('');
  const [manualSsid, setManualSsid] = useState('');

  // --- кандидаты ---
  const [buckets, setBuckets] = useState<CandidateBuckets>({ popular: [], ssidBased: [], patterns: [], random: [] });
  const [usePopular, setUsePopular] = useState(true);
  const [useSsid, setUseSsid] = useState(true);
  const [usePatterns, setUsePatterns] = useState(true);
  const [randomCount, setRandomCount] = useState(20000);

  // --- состояние перебора ---
  const [running, setRunning] = useState(false);
  const [tested, setTested] = useState(0);
  const [total, setTotal] = useState(0);
  const [success, setSuccess] = useState<string | null>(null);
  const [status, setStatus] = useState<string>('');
  const [turbo, setTurbo] = useState(false);

  // --- офлайн-режим ---
  const [crackMode, setCrackMode] = useState<'pmkid' | 'pcap'>('pmkid');
  const [pmkidHex, setPmkidHex] = useState('');
  const [bssidHex, setBssidHex] = useState('');
  const [pcapPath, setPcapPath] = useState<string | null>(null);
  const [pcapInfo, setPcapInfo] = useState<PcapInfo | null>(null);

  const [logs, setLogs] = useState<string[]>([]);

  const tickerRef = useRef<TickerHandle>(null);
  const skipRef = useRef(false);
  const sessionRef = useRef<string | null>(null);

  const log = useCallback((line: string) => {
    setLogs((prev) => [`${new Date().toLocaleTimeString()}  ${line}`, ...prev].slice(0, 200));
  }, []);

  // ---------------- сканирование ----------------

  const scan = useCallback(async () => {
    setScanning(true);
    setScanError(null);
    try {
      const list = await WifiPriz.getNearbyNetworksAsync();
      setNetworks(list);
      log(`Найдено сетей: ${list.length}`);
      const cur = await WifiPriz.getCurrentNetworkAsync();
      setCurrent(cur);
      if (cur?.ssid) log(`Текущая сеть: ${cur.ssid}`);
    } catch (e: any) {
      const msg = e?.message ?? String(e);
      setScanError(msg);
      log(`Ошибка сканирования: ${msg}`);
    } finally {
      setScanning(false);
    }
  }, [log]);

  useEffect(() => {
    scan();
  }, [scan]);

  // ---------------- кандидаты ----------------

  const rebuild = useCallback(() => {
    const ssid = (target || manualSsid || '').trim();
    const b = generateCandidates(ssid, {
      includePopular: usePopular,
      includeSsid: useSsid,
      includePatterns: usePatterns,
      randomCount,
    });
    setBuckets(b);
    const totalCount = b.popular.length + b.ssidBased.length + b.patterns.length + b.random.length;
    setTotal(totalCount);
    log(`Кандидатов собрано: ${totalCount}`);
  }, [target, manualSsid, usePopular, useSsid, usePatterns, randomCount, log]);

  useEffect(() => {
    rebuild();
  }, [rebuild]);

  const candidateList = useMemo(
    () => flatten(buckets, ['popular', 'ssidBased', 'patterns', 'random']),
    [buckets]
  );

  const pickTarget = (ssid: string) => {
    setTarget(ssid);
    setManualSsid('');
    setTab('live');
    log(`Цель: ${ssid}`);
  };

  // ---------------- офлайн-перебор (PMKID / pcap) ----------------

  const runOffline = useCallback(async () => {
    if (running) return;
    const ssid = (target || manualSsid || '').trim();
    if (!ssid && crackMode === 'pmkid') {
      setStatus('Нужен SSID цели');
      return;
    }
    if (crackMode === 'pmkid' && pmkidHex.trim().length !== 32) {
      setStatus('PMKID: 32 hex-символа');
      return;
    }
    if (crackMode === 'pcap' && !pcapPath) {
      setStatus('Сначала импортируй .pcap');
      return;
    }
    if (candidateList.length === 0) {
      setStatus('Список кандидатов пуст');
      return;
    }

    setRunning(true);
    setSuccess(null);
    setTested(0);
    setStatus('перебор…');
    tickerRef.current?.reset();

    try {
      const session = await WifiPriz.createSessionAsync(
        crackMode,
        ssid,
        pmkidHex.trim(),
        bssidHex.trim(),
        pcapPath ?? '',
        candidateList
      );
      sessionRef.current = session.sessionId;
      log(`Сессия ${session.sessionId}: ${session.total} кандидатов`);

      for (;;) {
        const step = await WifiPriz.stepSessionAsync(session.sessionId);
        if (step.found) {
          setSuccess(step.found);
          setStatus('найдено');
          log(`ПАРОЛЬ НАЙДЕН: ${step.found}`);
          break;
        }
        if (step.done) {
          setStatus('перебор завершён — не найдено');
          log('Перебор завершён, совпадений нет');
          break;
        }
        if (step.candidate) tickerRef.current?.push(step.candidate);
        setTested(step.tested);
        if (!turbo) await delay(40);
      }
    } catch (e: any) {
      const msg = e?.message ?? String(e);
      setStatus(msg);
      log(`Ошибка: ${msg}`);
    } finally {
      setRunning(false);
    }
  }, [running, target, manualSsid, crackMode, pmkidHex, bssidHex, pcapPath, candidateList, turbo, log]);

  // ---------------- живой режим 1/1 ----------------

  const [liveIndex, setLiveIndex] = useState(0);

  const startLive = useCallback(async () => {
    const ssid = (target || manualSsid || '').trim();
    if (!ssid) { setStatus('Выбери или введи сеть'); return; }
    if (candidateList.length === 0) { setStatus('Список кандидатов пуст'); return; }
    setRunning(true);
    setSuccess(null);
    setTested(0);
    setLiveIndex(0);
    setStatus('копирую первый вариант');
    tickerRef.current?.reset();
    skipRef.current = false;
  }, [target, manualSsid, candidateList]);

  // выдаём кандидатов по одному и смотрим, подключился ли телефон к сети
  useEffect(() => {
    if (!running || success) return;
    const ssid = (target || manualSsid || '').trim();
    if (!ssid) return;

    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;

    const next = async () => {
      if (cancelled) return;
      const candidate = candidateList[liveIndex];
      if (!candidate) {
        setRunning(false);
        setStatus('варианты закончились');
        return;
      }
      tickerRef.current?.push(candidate);
      setTested(liveIndex + 1);
      try {
        await WifiPriz.copyToClipboardAsync(candidate);
      } catch {
        /* буфер может быть недоступен — не критично */
      }
      setStatus('вставь пароль в Настройки → Wi-Fi');

      // ждём: пользователь вставил и подключился, либо нажал «Следующий»
      const started = Date.now();
      const poll = async () => {
        if (cancelled) return;
        if (skipRef.current) {
          skipRef.current = false;
          setLiveIndex((i) => i + 1);
          return;
        }
        try {
          const cur = await WifiPriz.getCurrentNetworkAsync();
          if (cur?.ssid && cur.ssid === ssid) {
            setSuccess(candidate);
            setStatus('сеть подтверждена');
            log(`ПАРОЛЬ НАЙДЕН: ${candidate}`);
            setRunning(false);
            return;
          }
        } catch {
          /* игнорируем */
        }
        if (Date.now() - started > 30000) {
          setLiveIndex((i) => i + 1);
          return;
        }
        timer = setTimeout(poll, 1200);
      };
      timer = setTimeout(poll, 600);
    };

    next();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [running, liveIndex, candidateList, target, manualSsid, success, log]);

  const stopAll = useCallback(async () => {
    setRunning(false);
    skipRef.current = true;
    if (sessionRef.current) {
      try { await WifiPriz.cancelSessionAsync(sessionRef.current); } catch { /* ignore */ }
      sessionRef.current = null;
    }
    setStatus('остановлено');
  }, []);

  // ---------------- pcap ----------------

  const importPcap = useCallback(async () => {
    try {
      const path = await WifiPriz.pickPcapAsync();
      if (!path) return;
      setPcapPath(path);
      const info = await WifiPriz.inspectPcapAsync(path);
      setPcapInfo(info);
      if (info) {
        log(`pcap: AP ${info.apMac}, STA ${info.staMac}, тип ${info.descriptorType}`);
        setBssidHex(info.apMac.replace(/:/g, ''));
      } else {
        log('Handshake в pcap не найден');
      }
    } catch (e: any) {
      log(`Ошибка импорта: ${e?.message ?? e}`);
    }
  }, [log]);

  // ---------------- UI ----------------

  const strength = (rssi: number) => {
    const bars = Math.max(1, Math.min(4, Math.round(rssi * 4)));
    return '▮'.repeat(bars) + '▯'.repeat(4 - bars);
  };

  return (
    <View style={styles.root}>
      <StatusBar style="light" />
      <ScrollView contentContainerStyle={styles.scroll} keyboardShouldPersistTaps="handled">
        <Text style={styles.title}>WiFi Priz</Text>
        <Text style={styles.subtitle}>перебор паролей · локально, на процессоре телефона</Text>

        {/* вкладки */}
        <View style={styles.tabs}>
          {([
            ['scan', 'Скан'],
            ['live', 'Перебор'],
            ['crack', 'Офлайн'],
            ['log', 'Лог'],
          ] as [Tab, string][]).map(([key, label]) => (
            <Pressable
              key={key}
              onPress={() => setTab(key)}
              style={[styles.tab, tab === key && styles.tabActive]}>
              <Text style={[styles.tabText, tab === key && styles.tabTextActive]}>{label}</Text>
            </Pressable>
          ))}
        </View>

        {tab === 'scan' && (
          <View style={styles.card}>
            <Text style={styles.cardTitle}>Сети рядом</Text>
            {current?.ssid ? (
              <View style={styles.currentBox}>
                <Text style={styles.currentLabel}>ПОДКЛЮЧЁН</Text>
                <Text style={styles.currentSsid}>{current.ssid}</Text>
                {current.bssid ? <Text style={styles.dim}>{current.bssid}</Text> : null}
              </View>
            ) : null}

            {scanError ? <Text style={styles.error}>{scanError}</Text> : null}

            <Pressable style={styles.button} onPress={scan} disabled={scanning}>
              {scanning ? <ActivityIndicator color="#fff" /> : <Text style={styles.buttonText}>Сканировать</Text>}
            </Pressable>

            {networks.length === 0 && !scanning ? (
              <Text style={styles.dim}>
                {HAS_NATIVE
                  ? 'Пока пусто. Нужен доступ к геопозиции — iOS так прячет список сетей.'
                  : 'В Expo Go iOS не отдаёт список сетей. Впиши SSID вручную на вкладке «Перебор» — остальное работает.'}
              </Text>
            ) : null}

            {networks.map((n, i) => (
              <Pressable key={`${n.ssid}-${i}`} style={styles.netRow} onPress={() => pickTarget(n.ssid)}>
                <View style={{ flex: 1 }}>
                  <Text style={styles.netSsid} numberOfLines={1}>{n.ssid}</Text>
                  <Text style={styles.dim}>{n.secure ? '🔒 WPA/WPA2' : '○ открытая'}{n.bssid ? ` · ${n.bssid}` : ''}</Text>
                </View>
                <Text style={styles.bars}>{strength(n.rssi)}</Text>
              </Pressable>
            ))}
          </View>
        )}

        {tab === 'live' && (
          <View style={styles.card}>
            <Text style={styles.cardTitle}>Живая проверка 1/1</Text>
            <Text style={styles.dim}>
              Приложение не подключает телефон к сети программно. Оно выдаёт один вариант,
              копирует его в буфер и ждёт, пока ты вставишь его в системном диалоге iOS.
              Как только айфон окажется в этой сети — в окне загорается SUCCESS.
            </Text>

            <Text style={styles.label}>Сеть-цель</Text>
            <TextInput
              style={styles.input}
              value={target || manualSsid}
              onChangeText={(v) => { setManualSsid(v); setTarget(''); }}
              placeholder="SSID сети"
              placeholderTextColor="#4c5b73"
              autoCapitalize="none"
            />

            <Text style={styles.label}>Источники кандидатов</Text>
            <ToggleRow label="Топ популярных паролей" value={usePopular} onChange={setUsePopular} />
            <ToggleRow label="Вариации от SSID" value={useSsid} onChange={setUseSsid} />
            <ToggleRow label="Паттерны и случайные" value={usePatterns} onChange={setUsePatterns} />

            <Text style={styles.label}>Кандидатов: {candidateList.length}</Text>

            <View style={styles.row}>
              <Pressable style={[styles.button, styles.buttonHalf]} onPress={startLive} disabled={running}>
                <Text style={styles.buttonText}>{running ? 'Идёт…' : 'Запустить 1/1'}</Text>
              </Pressable>
              <Pressable
                style={[styles.button, styles.buttonGhost, styles.buttonHalf]}
                onPress={() => { skipRef.current = true; }}>
                <Text style={styles.buttonText}>Следующий вариант</Text>
              </Pressable>
            </View>

            <Pressable
              style={styles.buttonSuccess}
              onPress={() => {
                const candidate = candidateList[liveIndex];
                if (!candidate) return;
                setSuccess(candidate);
                setStatus('подтверждено вручную');
                log(`ПАРОЛЬ НАЙДЕН (вручную): ${candidate}`);
                setRunning(false);
              }}>
              <Text style={styles.buttonSuccessText}>Я подключился — это тот пароль</Text>
            </Pressable>

            <Pressable style={styles.buttonGhostFull} onPress={stopAll}>
              <Text style={styles.dim}>Остановить</Text>
            </Pressable>

            <Pressable
              style={styles.buttonGhostFull}
              onPress={() => Linking.openURL('App-Prefs:root=WIFI').catch(() => {})}>
              <Text style={styles.dim}>Открыть настройки Wi-Fi</Text>
            </Pressable>
          </View>
        )}

        {tab === 'crack' && (
          <View style={styles.card}>
            <Text style={styles.cardTitle}>Офлайн-перебор (математика, без сети)</Text>
            <Text style={styles.dim}>
              Приложение берёт ключевой материал точки доступа (PMKID или 4-way handshake)
              и проверяет кандидаты локально: PBKDF2-HMAC-SHA1 → PMK → сравнение.
              Никаких попыток подключения к сети.
            </Text>

            <View style={styles.row}>
              <Pressable style={[styles.chip, crackMode === 'pmkid' && styles.chipActive]} onPress={() => setCrackMode('pmkid')}>
                <Text style={[styles.chipText, crackMode === 'pmkid' && styles.chipTextActive]}>PMKID</Text>
              </Pressable>
              <Pressable style={[styles.chip, crackMode === 'pcap' && styles.chipActive]} onPress={() => setCrackMode('pcap')}>
                <Text style={[styles.chipText, crackMode === 'pcap' && styles.chipTextActive]}>.pcap handshake</Text>
              </Pressable>
            </View>

            {crackMode === 'pmkid' ? (
              <>
                <Text style={styles.label}>PMKID (32 hex-символа)</Text>
                <TextInput
                  style={styles.input}
                  value={pmkidHex}
                  onChangeText={setPmkidHex}
                  placeholder="a1b2c3…"
                  placeholderTextColor="#4c5b73"
                  autoCapitalize="none"
                />
                <Text style={styles.label}>BSSID точки доступа</Text>
                <TextInput
                  style={styles.input}
                  value={bssidHex}
                  onChangeText={setBssidHex}
                  placeholder="AA:BB:CC:DD:EE:FF"
                  placeholderTextColor="#4c5b73"
                  autoCapitalize="characters"
                />
              </>
            ) : (
              <>
                <Pressable style={styles.button} onPress={importPcap}>
                  <Text style={styles.buttonText}>Импортировать .pcap</Text>
                </Pressable>
                {pcapPath ? <Text style={styles.dim}>Файл: {pcapPath.split('/').pop()}</Text> : null}
                {pcapInfo ? (
                  <Text style={styles.dim}>
                    AP {pcapInfo.apMac} · STA {pcapInfo.staMac} · тип {pcapInfo.descriptorType} (3 = AES/CCMP)
                  </Text>
                ) : null}
              </>
            )}

            <Text style={styles.label}>Сеть-цель (SSID)</Text>
            <TextInput
              style={styles.input}
              value={target || manualSsid}
              onChangeText={(v) => { setManualSsid(v); setTarget(''); }}
              placeholder="SSID"
              placeholderTextColor="#4c5b73"
              autoCapitalize="none"
            />

            <ToggleRow label="Турбо (без анимации паузы)" value={turbo} onChange={setTurbo} />

            <View style={styles.row}>
              <Pressable style={[styles.button, styles.buttonHalf]} onPress={runOffline} disabled={running}>
                <Text style={styles.buttonText}>{running ? 'Перебор…' : 'Перебирать'}</Text>
              </Pressable>
              <Pressable style={[styles.button, styles.buttonGhost, styles.buttonHalf]} onPress={stopAll}>
                <Text style={styles.buttonText}>Стоп</Text>
              </Pressable>
            </View>
          </View>
        )}

        {tab === 'log' && (
          <View style={styles.card}>
            <Text style={styles.cardTitle}>Лог</Text>
            {logs.length === 0 ? <Text style={styles.dim}>Пусто</Text> : null}
            {logs.map((l, i) => (
              <Text key={i} style={styles.logLine}>{l}</Text>
            ))}
          </View>
        )}
      </ScrollView>

      {(running || success) && (
        <Ticker
          ref={tickerRef}
          ssid={target || manualSsid}
          tested={tested}
          total={total}
          success={success}
          status={status}
        />
      )}
    </View>
  );
}

function ToggleRow({ label, value, onChange }: { label: string; value: boolean; onChange: (v: boolean) => void }) {
  return (
    <View style={styles.toggleRow}>
      <Text style={styles.toggleLabel}>{label}</Text>
      <Switch value={value} onValueChange={onChange} trackColor={{ true: C.accent, false: '#22304a' }} />
    </View>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1, backgroundColor: C.bg },
  scroll: { padding: 16, paddingBottom: 120, paddingTop: 54 },
  title: { color: C.text, fontSize: 26, fontWeight: '800', letterSpacing: 0.5 },
  subtitle: { color: C.dim, fontSize: 12, marginTop: 2, marginBottom: 14 },
  tabs: { flexDirection: 'row', gap: 8, marginBottom: 14 },
  tab: {
    paddingVertical: 8, paddingHorizontal: 14, borderRadius: 10,
    backgroundColor: C.card, borderWidth: 1, borderColor: C.border,
  },
  tabActive: { backgroundColor: '#1b2740', borderColor: C.accent },
  tabText: { color: C.dim, fontSize: 13, fontWeight: '600' },
  tabTextActive: { color: C.text },
  card: {
    backgroundColor: C.card, borderRadius: 18, borderWidth: 1, borderColor: C.border,
    padding: 16, gap: 10,
  },
  cardTitle: { color: C.text, fontSize: 16, fontWeight: '700', marginBottom: 2 },
  dim: { color: C.dim, fontSize: 12, lineHeight: 17 },
  error: { color: C.red, fontSize: 12 },
  label: { color: C.dim, fontSize: 11, textTransform: 'uppercase', letterSpacing: 1, marginTop: 6 },
  input: {
    backgroundColor: C.card2, borderRadius: 12, borderWidth: 1, borderColor: C.border,
    color: C.text, paddingHorizontal: 14, paddingVertical: 11, fontFamily: C.mono, fontSize: 13,
  },
  button: {
    backgroundColor: C.accent, borderRadius: 12, paddingVertical: 13, alignItems: 'center',
  },
  buttonHalf: { flex: 1 },
  buttonGhost: { backgroundColor: '#1b2740' },
  buttonGhostFull: {
    backgroundColor: 'transparent', borderRadius: 12, paddingVertical: 10, alignItems: 'center',
    borderWidth: 1, borderColor: C.border,
  },
  buttonText: { color: '#06111f', fontWeight: '800', fontSize: 14 },
  buttonSuccess: {
    backgroundColor: 'transparent', borderRadius: 12, paddingVertical: 12, alignItems: 'center',
    borderWidth: 1, borderColor: '#1d3a2c', marginTop: 8,
  },
  buttonSuccessText: { color: '#22c55e', fontWeight: '800', fontSize: 13 },
  row: { flexDirection: 'row', gap: 10, marginTop: 4 },
  netRow: {
    flexDirection: 'row', alignItems: 'center', gap: 10,
    paddingVertical: 10, paddingHorizontal: 12, borderRadius: 12,
    backgroundColor: C.card2, borderWidth: 1, borderColor: C.border,
  },
  netSsid: { color: C.text, fontSize: 14, fontWeight: '600' },
  bars: { color: C.green, fontSize: 12, letterSpacing: -1 },
  currentBox: {
    backgroundColor: '#0d1a16', borderRadius: 12, borderWidth: 1, borderColor: '#1d3a2c', padding: 12,
  },
  currentLabel: { color: C.green, fontSize: 10, letterSpacing: 2, fontWeight: '800' },
  currentSsid: { color: C.text, fontSize: 17, fontWeight: '800', marginVertical: 2 },
  toggleRow: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between' },
  toggleLabel: { color: C.text, fontSize: 13 },
  chip: {
    paddingVertical: 8, paddingHorizontal: 14, borderRadius: 10,
    backgroundColor: C.card2, borderWidth: 1, borderColor: C.border,
  },
  chipActive: { borderColor: C.accent, backgroundColor: '#1b2740' },
  chipText: { color: C.dim, fontSize: 12, fontWeight: '600' },
  chipTextActive: { color: C.text },
  logLine: { color: '#93a5bf', fontSize: 11, fontFamily: C.mono, marginBottom: 3 },
});
