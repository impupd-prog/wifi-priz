import React, { forwardRef, useEffect, useImperativeHandle, useRef, useState } from 'react';
import { Animated, StyleSheet, Text, View } from 'react-native';

const LINE = 19;
const SLOTS = 5;

export type TickerHandle = {
  push: (text: string) => void;
  reset: () => void;
  lock: (text: string) => void;
};

type Props = {
  ssid: string;
  tested: number;
  total: number;
  success?: string | null;
  status?: string;
  top?: number;
  left?: number;
};

/**
 * Небольшое «окошко-кассета» в левом верхнем углу.
 * Варианты пароля пролетают через окно, пока не найдётся верный —
 * тогда он замирает и становится зелёным, рядом горит SUCCESS.
 */
const Ticker = forwardRef<TickerHandle, Props>((props, ref) => {
  const { ssid, tested, total, success, status } = props;

  const [slots, setSlots] = useState<string[]>(() => Array(SLOTS).fill(''));
  const slotsRef = useRef<string[]>(Array(SLOTS).fill(''));
  const offset = useRef(new Animated.Value(0)).current;
  const glow = useRef(new Animated.Value(0)).current;

  useImperativeHandle(ref, () => ({
    push(text: string) {
      if (success) return;
      slotsRef.current = [...slotsRef.current.slice(1), text];
      setSlots(slotsRef.current.slice());
    },
    reset() {
      slotsRef.current = Array(SLOTS).fill('');
      setSlots(slotsRef.current.slice());
    },
    lock(_text: string) {
      // фиксация происходит через проп success
    },
  }));

  useEffect(() => {
    offset.setValue(0);
    const anim = Animated.timing(offset, {
      toValue: 1,
      duration: 200,
      useNativeDriver: true,
    });
    anim.start();
  }, [slots]);

  useEffect(() => {
    Animated.timing(glow, {
      toValue: success ? 1 : 0,
      duration: 320,
      useNativeDriver: true,
    }).start();
  }, [success]);

  const containerShift = offset.interpolate({
    inputRange: [0, 1],
    outputRange: [LINE, 0],
  });

  const borderColor = success ? 'rgba(61, 220, 132, 0.85)' : 'rgba(120, 170, 255, 0.28)';
  const accent = success ? '#3ddc84' : '#7aa2ff';

  return (
    <View
      style={[
        styles.window,
        { borderColor, shadowColor: success ? '#3ddc84' : '#000' },
        { top: props.top ?? 54, left: props.left ?? 12 },
      ]}>
      <View style={styles.header}>
        <View style={[styles.dot, { backgroundColor: accent }]} />
        <Text numberOfLines={1} style={styles.ssid}>
          {ssid || '—'}
        </Text>
        <Text style={styles.counter}>
          {total > 0 ? `${tested}/${total}` : ''}
        </Text>
      </View>

      {success ? (
        <View style={styles.successBox}>
          <Text style={styles.successBadge}>SUCCESS</Text>
          <Text style={styles.successPass} numberOfLines={1}>
            {success}
          </Text>
          <Text style={styles.successHint}>сеть: {ssid}</Text>
        </View>
      ) : (
        <View style={styles.marqueeClip}>
          <Animated.View style={{ transform: [{ translateY: containerShift }] }}>
            {slots.map((text, index) => {
              const age = SLOTS - 1 - index; // 0 — самый свежий
              const opacity = Math.max(0.08, 1 - age * 0.22);
              return (
                <Text
                  key={`${index}-${text}`}
                  numberOfLines={1}
                  style={[
                    styles.candidate,
                    { opacity },
                    age === 0 && styles.candidateFresh,
                  ]}>
                  {text || ' '}
                </Text>
              );
            })}
          </Animated.View>
        </View>
      )}

      {status ? <Text style={styles.status}>{status}</Text> : null}
    </View>
  );
});

const styles = StyleSheet.create({
  window: {
    position: 'absolute',
    width: 292,
    borderRadius: 16,
    borderWidth: 1,
    backgroundColor: 'rgba(9, 13, 20, 0.94)',
    paddingHorizontal: 12,
    paddingVertical: 9,
    shadowOpacity: 0.55,
    shadowRadius: 14,
    shadowOffset: { width: 0, height: 6 },
    elevation: 12,
  },
  header: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 6,
    marginBottom: 6,
  },
  dot: { width: 7, height: 7, borderRadius: 4 },
  ssid: { flex: 1, color: '#9fb3d1', fontSize: 11, fontWeight: '600' },
  counter: { color: '#5c6b85', fontSize: 10, fontVariant: ['tabular-nums'] },
  marqueeClip: { height: LINE * SLOTS, overflow: 'hidden' },
  candidate: {
    color: '#e6edf3',
    fontSize: 12.5,
    lineHeight: LINE,
    fontFamily: 'Menlo',
  },
  candidateFresh: { color: '#ffffff', fontWeight: '700' },
  successBox: { paddingVertical: 2 },
  successBadge: {
    color: '#3ddc84',
    fontSize: 10,
    fontWeight: '800',
    letterSpacing: 2,
    marginBottom: 2,
  },
  successPass: {
    color: '#3ddc84',
    fontSize: 16,
    fontWeight: '800',
    fontFamily: 'Menlo',
  },
  successHint: { color: '#6f8299', fontSize: 10, marginTop: 2 },
  status: { color: '#6f8299', fontSize: 10, marginTop: 5 },
});

export default Ticker;
