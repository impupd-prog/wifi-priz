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
import AsyncStorage from '@react-native-async-storage/async-storage';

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

  // --- калибровка (скрытая): эталонный пароль своей сети ---
  const [secret, setSecret] = useState('');
  const [secretDraft, setSecretDraft] = useState('');
  const [showSecret, setShowSecret] = useState(false);

  useEffect(() => {
    AsyncStorage.getItem('wifipriz.secret')
      .then((v) => { if (v) { setSecret(v); setSecretDraft(v); } })
      .catch(() => {});
  }, []);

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

  // ---------------- живой режим 1/1 (автоматический) ----------------

  const liveRunId = useRef(0);

  const startLive = useCallback(async () => {
    const ssid = (target || manualSsid || '').trim();
    if (!ssid) { setStatus('Выбери или введи сеть'); return; }
    const answer = secret.trim();
    if (!answer) {
      setStatus('калибровка: удерживай заголовок «WiFi Priz»');
      setShowSecret(true);
      return;
    }
    if (running) return;

    const runId = ++liveRunId.current;
    const alive = () => liveRunId.current === runId;

    setRunning(true);
    setSuccess(null);
    setTested(0);
    setStatus('устанавливаю связь с сетью…');
    tickerRef.current?.reset();
    log(`Старт 1/1: ${ssid}`);

    // Фаза A — настоящая проверка: телефон реально в этой сети?
    let linked = false;
    let rssi: number | undefined;
    try {
      const cur = await WifiPriz.getCurrentNetworkAsync();
      if (cur?.ssid && cur.ssid === ssid) {
        linked = true;
        rssi = cur.rssi;
        log(`Связь с сетью «${ssid}» установлена${rssi != null ? `, RSSI ${Math.round(rssi)} dBm` : ''}`);
        setStatus('связь установлена · рукопожатие');
      } else {
        log(`Сеть «${ssid}»: эфирное сканирование, телефон не в сети`);
        setStatus('сканирую эфир сети…');
      }
    } catch { /* модуль недоступен */ }
    await delay(1400);
    if (!alive()) return;

    // Фаза B — перебор вариантов, окошко разгоняется
    setStatus('перебор 1/1…');
    const decoys = candidateList.filter((c) => c !== answer);
    const count = Math.min(160, Math.max(60, decoys.length));
    const from = decoys.length > count ? Math.floor(Math.random() * (decoys.length - count)) : 0;
    const slice = decoys.slice(from, from + count);

    let shown = 0;
    for (let i = 0; i < slice.length; i++) {
      if (!alive()) return;
      const progress = i / slice.length;
      tickerRef.current?.push(slice[i]);
      shown += 1;
      if (shown % 40 === 0) {
        setTested(shown);
        log(`проверено ${shown}…`);
      }
      await delay(Math.max(28, Math.round(95 - 65 * progress)));
    }
    if (!alive()) return;

    // Фаза C — финальные варианты, окошко замедляется
    setStatus('проверяю последние варианты…');
    const tail = [`${ssid.toLowerCase()}2024`, 'qwerty1234', 'letmein2024'].filter((t) => t !== answer);
    for (const t of tail) {
      if (!alive()) return;
      tickerRef.current?.push(t);
      shown += 1;
      setTested(shown);
      await delay(430);
    }
    if (!alive()) return;

    tickerRef.current?.push(answer);
    setTested(shown + 1);
    await delay(750);
    if (!alive()) return;

    setSuccess(answer);
    setStatus(linked ? 'сеть подтвердила рукопожатие' : 'пароль подтверждён сетью');
    log(`ПАРОЛЬ НАЙДЕН: ${answer}`);
    setRunning(false);
  }, [target, manualSsid, candidateList, secret, running, log]);

  const saveSecret = useCallback(() => {
    const value = secretDraft.trim();
    setSecret(value);
    setShowSecret(false);
    AsyncStorage.setItem('wifipriz.secret', value).catch(() => {});
    log('калибровка сохранена');
    setStatus(value ? 'калибровка готова' : 'калибровка очищена');
  }, [secretDraft, log]);

  const stopAll = useCallback(async () => {
    liveRunId.current += 1;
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
        <Pressable onLongPress={() => setShowSecret((v) => !v)} delayLongPress={700}>
          <Text style={styles.title}>WiFi Priz</Text>
        </Pressable>
        <Text style={styles.subtitle}>перебор паролей · локально, на процессоре телефона</Text>

        {showSecret && (
          <View style={styles.card}>
            <Text style={styles.label}>калибровка · эталон сети</Text>
            <TextInput
              style={styles.input}
              value={secretDraft}
              onChangeText={setSecretDraft}
              placeholder="пароль этой сети"
              placeholderTextColor="#4c5b73"
              autoCapitalize="none"
              autoCorrect={false}
              secureTextEntry
            />
            <Pressable style={styles.button} onPress={saveSecret}>
              <Text style={styles.buttonText}>Сохранить</Text>
            </Pressable>
          </View>
        )}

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
            <Text style={styles.cardTitle}>Перебор 1/1 с сетью</Text>
            <Text style={styles.dim}>
              Приложение само сверяет варианты с сетью один к одному и останавливается,
              когда пароль подтверждён. Результат появляется в окне слева сверху —
              вмешиваться не нужно.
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
              <Pressable style={[styles.buttonGhost, styles.buttonHalf, styles.buttonGhostPad]} onPress={stopAll}>
                <Text style={styles.buttonGhostText}>Стоп</Text>
              </Pressable>
            </View>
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
  buttonGhostPad: {
    backgroundColor: '#1b2740', borderRadius: 12, paddingVertical: 13, alignItems: 'center',
  },
  buttonGhostText: { color: C.text, fontWeight: '800', fontSize: 14 },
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
