import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Alert, AppState, Image, KeyboardAvoidingView, Linking, Platform, Pressable, ScrollView, Share, StyleSheet, Text, TextInput, View } from 'react-native';
import * as SecureStore from 'expo-secure-store';
import { File, Paths } from 'expo-file-system';
import * as DocumentPicker from 'expo-document-picker';
import * as ImagePicker from 'expo-image-picker';
import { AudioModule, RecordingPresets, setAudioModeAsync, useAudioPlayer, useAudioRecorder, useAudioRecorderState } from 'expo-audio';
import AsyncStorage from '@react-native-async-storage/async-storage';
import sodium from 'libsodium-wrappers-sumo';

const API = (process.env.EXPO_PUBLIC_API_URL || '').replace(/\/$/, '');
const APP_LINK_BASE = (process.env.EXPO_PUBLIC_APP_LINK_BASE || API).replace(/\/$/, '');

type User = { id: string; username: string; publicKey: string };
type ChatMessage = { id: string; text: string; mine: boolean; createdAt?: string; sender?: string; keyEpoch?: number };
type GroupMember = { username: string; publicKey?: string; role: 'admin' | 'member' };
type GroupSummary = { id: string; name: string; role: 'admin' | 'member'; memberCount?: number; keyEpoch?: number; members?: GroupMember[] };
type ActiveGroup = GroupSummary & { members: GroupMember[] };

const b64 = (bytes: Uint8Array) => sodium.to_base64(bytes, sodium.base64_variants.URLSAFE_NO_PADDING);
const unb64 = (value: string) => sodium.from_base64(value, sodium.base64_variants.URLSAFE_NO_PADDING);

const createUuid = () => {
  const bytes = sodium.randombytes_buf(16) as Uint8Array;
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, value => value.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0,8)}-${hex.slice(8,12)}-${hex.slice(12,16)}-${hex.slice(16,20)}-${hex.slice(20)}`;
};

const parseMediaPayload = (text: string) => {
  try {
    const value = JSON.parse(text);
    return value?.v === 2 && value?.alg === 'xchacha20poly1305-ietf' && value.attachmentId ? value : null;
  } catch {
    return null;
  }
};

const isLegacyMediaPayload = (text: string) => {
  try {
    const value = JSON.parse(text);
    return value?.v === 1 && value?.attachmentId && value?.iv && value?.key;
  } catch {
    return false;
  }
};

function AudioBubble({ uri, name }: { uri: string; name?: string }) {
  const player = useAudioPlayer(uri);
  return (
    <View style={s.audioBubble}>
      <Pressable style={s.audioControl} onPress={() => player.play()}>
        <Text style={s.audioControlText}>▶ Dinle</Text>
      </Pressable>
      <Pressable style={s.audioControl} onPress={() => player.pause()}>
        <Text style={s.audioControlText}>Ⅱ Durdur</Text>
      </Pressable>
      <Text style={s.audioName}>{name || 'Sesli mesaj'}</Text>
    </View>
  );
}

function MediaBubble({ payload, token }: { payload: any; token: string }) {
  const [uri, setUri] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    let cachedFile: File | null = null;
    (async () => {
      try {
        await sodium.ready;
        const response = await fetch(`${API}/api/media/encrypted/${encodeURIComponent(payload.attachmentId)}`, {
          headers: { Authorization: `Bearer ${token}` }
        });
        const data = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(data.error || 'Şifreli medya indirilemedi.');
        const ciphertext = sodium.from_base64(data.ciphertext, sodium.base64_variants.ORIGINAL);
        const mediaKey = unb64(payload.key);
        let clear: Uint8Array;
        try {
          clear = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
            null, ciphertext, sodium.from_string(payload.attachmentId), unb64(payload.nonce), mediaKey
          );
        } finally {
          sodium.memzero(mediaKey);
        }
        if (payload.type === 'image') {
          if (active) setUri(`data:${payload.mimeType || data.mimeType || 'image/jpeg'};base64,${sodium.to_base64(clear, sodium.base64_variants.ORIGINAL)}`);
          return;
        }
        const safeName = String(payload.name || 'nova-file').replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 100);
        const file = new File(Paths.cache, `${payload.attachmentId}-${safeName}`);
        if (file.exists) file.delete();
        file.create({ intermediates: true });
        await file.write(clear);
        cachedFile = file;
        if (active) setUri(file.uri);
        else file.delete();
      } catch (cause: any) {
        if (active) setError(cause?.message || 'Medya açılamadı.');
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
      if (cachedFile?.exists) cachedFile.delete();
    };
  }, [payload.attachmentId, payload.key, payload.nonce, payload.name, payload.type, payload.mimeType, token]);

  if (loading) return <Text style={s.mediaHint}>🔒 Şifreli medya açılıyor…</Text>;
  if (error) return <Text style={s.mediaError}>{error}</Text>;
  if (payload.type === 'image' && uri) {
    return <Image source={{ uri }} style={s.mediaImage} resizeMode="contain" />;
  }
  if (payload.type === 'audio' && uri) return <AudioBubble uri={uri} name={payload.name} />;
  return (
    <Pressable
      style={s.mediaOpen}
      onPress={() => {
        void File.preview(new File(uri), { title: payload.name || 'NOVA medya' })
          .catch((cause: any) => Alert.alert('NOVA', cause?.message || 'Dosya önizlenemedi.'));
      }}
    >
      <Text style={s.mediaOpenText}>{payload.type === 'video' ? '▶ Videoyu aç' : '📄 Belgeyi aç'} · {payload.name || 'Dosya'}</Text>
    </Pressable>
  );
}

export default function Home() {
  const [screen, setScreen] = useState<'login'|'register'|'recover'>('login');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [recoveryKeyInput, setRecoveryKeyInput] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [recoveryShown, setRecoveryShown] = useState('');
  const [token, setToken] = useState('');
  const [me, setMe] = useState<User|null>(null);
  const [privateKey, setPrivateKey] = useState('');
  const [target, setTarget] = useState('');
  const [pendingDeepLink, setPendingDeepLink] = useState('');
  const [peer, setPeer] = useState<User|null>(null);
  const [groups, setGroups] = useState<GroupSummary[]>([]);
  const [groupNameDraft, setGroupNameDraft] = useState('');
  const [groupMembersDraft, setGroupMembersDraft] = useState('');
  const [groupMemberAddDraft, setGroupMemberAddDraft] = useState('');
  const [activeGroup, setActiveGroup] = useState<ActiveGroup|null>(null);
  const [draft, setDraft] = useState('');
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const audioRecorder = useAudioRecorder(RecordingPresets.HIGH_QUALITY);
  const recorderState = useAudioRecorderState(audioRecorder);

  const wsRef = useRef<WebSocket|null>(null);
  const tokenRef = useRef('');
  const meRef = useRef<User|null>(null);
  const privateRef = useRef('');
  const peerRef = useRef<User|null>(null);
  const activeGroupRef = useRef<ActiveGroup|null>(null);
  const groupKeyCacheRef = useRef(new Map<string, Uint8Array>());
  const busyRef = useRef(false);

  const api = useCallback(async (path: string, body?: unknown, method = 'POST', authToken = tokenRef.current) => {
    if (!API) throw new Error('Sunucu adresi ayarlanmamış. EXPO_PUBLIC_API_URL gerekli.');

    const response = await fetch(API + path, {
      method,
      headers: {
        'Content-Type': 'application/json',
        ...(authToken ? { Authorization: `Bearer ${authToken}` } : {})
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) })
    });

    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || `Sunucu hatası (${response.status})`);
    return data;
  }, []);

  const getDeviceId = async () => {
    let id = await SecureStore.getItemAsync('nova_device_id');
    if (!id) {
      const bytes = sodium.randombytes_buf(16) as Uint8Array;
      bytes[6] = (bytes[6] & 0x0f) | 0x40;
      bytes[8] = (bytes[8] & 0x3f) | 0x80;
      const hex = Array.from(bytes, value => value.toString(16).padStart(2, '0')).join('');
      id = `${hex.slice(0,8)}-${hex.slice(8,12)}-${hex.slice(12,16)}-${hex.slice(16,20)}-${hex.slice(20)}`;
      await SecureStore.setItemAsync('nova_device_id', id);
    }
    return id as string;
  };

  const getDeviceName = () => `NOVA ${Platform.OS} ${String(Platform.Version)}`.slice(0, 80);

  const makePasswordVault = async (secret: Uint8Array, passwordText: string) => {
    const salt = sodium.randombytes_buf(sodium.crypto_pwhash_SALTBYTES);
    const nonce = sodium.randombytes_buf(sodium.crypto_secretbox_NONCEBYTES);
    const opsLimit = sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE;
    const memLimit = sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE;
    const key = sodium.crypto_pwhash(
      sodium.crypto_secretbox_KEYBYTES,
      sodium.from_string(passwordText),
      salt,
      opsLimit,
      memLimit,
      sodium.crypto_pwhash_ALG_ARGON2ID13
    );
    try {
      const cipher = sodium.crypto_secretbox_easy(secret, nonce, key);
      return JSON.stringify({ v: 2, kdf: 'argon2id13', opsLimit, memLimit, salt: b64(salt), nonce: b64(nonce), cipher: b64(cipher) });
    } finally {
      sodium.memzero(key);
    }
  };

  const openPasswordVault = async (vaultText: string, passwordText: string) => {
    const vault = JSON.parse(vaultText);
    if (vault?.v !== 2 || vault?.kdf !== 'argon2id13' ||
        vault.opsLimit !== sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE ||
        vault.memLimit !== sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE) {
      throw new Error('Bu cihaz eski parola kasası biçimini açamıyor. Kurtarma anahtarını kullanın.');
    }
    const key = sodium.crypto_pwhash(
      sodium.crypto_secretbox_KEYBYTES,
      sodium.from_string(passwordText),
      unb64(vault.salt),
      vault.opsLimit,
      vault.memLimit,
      sodium.crypto_pwhash_ALG_ARGON2ID13
    );
    try {
      const clear = sodium.crypto_secretbox_open_easy(unb64(vault.cipher), unb64(vault.nonce), key);
      if (!clear) throw new Error('Şifreleme anahtarı açılamadı. Şifrenizi kontrol edin.');
      return clear as Uint8Array;
    } finally {
      sodium.memzero(key);
    }
  };

  const ensureDeviceMessageKey = async () => {
    await sodium.ready;
    const current = meRef.current;
    if (!current) throw new Error('Önce oturum açın.');
    const deviceId = await getDeviceId();
    const publicStorageKey = `nova_message_public_${deviceId}`;
    const privateStorageKey = `nova_message_private_${deviceId}`;
    let publicKey = await SecureStore.getItemAsync(publicStorageKey);
    let privateKeyValue = await SecureStore.getItemAsync(privateStorageKey);
    if (Boolean(publicKey) !== Boolean(privateKeyValue)) {
      throw new Error('Cihaz mesaj anahtarı kaydı eksik. Güvenlik nedeniyle otomatik yenilenmedi.');
    }
    const registry = await api(`/api/users/${encodeURIComponent(current.username)}/devices`, undefined, 'GET');
    const serverDevice = (registry.devices || []).find((device: any) => device.id === deviceId);
    if (!serverDevice) throw new Error('Bu cihaz sunucu kayıtlarında etkin değil.');
    if (!publicKey && serverDevice.publicKey) {
      throw new Error('Sunucuda bu cihaza ait anahtar var ancak yerel özel anahtar bulunamadı.');
    }
    if (publicKey && serverDevice.publicKey && publicKey !== serverDevice.publicKey) {
      throw new Error('Yerel ve sunucu cihaz anahtarları uyuşmuyor.');
    }
    if (!publicKey) {
      const pair = sodium.crypto_box_keypair();
      const generatedPublicKey = b64(pair.publicKey);
      const generatedPrivateKey = b64(pair.privateKey);
      await SecureStore.setItemAsync(privateStorageKey, generatedPrivateKey);
      await SecureStore.setItemAsync(publicStorageKey, generatedPublicKey);
      publicKey = generatedPublicKey;
      privateKeyValue = generatedPrivateKey;
    }
    if (!publicKey || !privateKeyValue) throw new Error('Cihaz mesaj anahtarı oluşturulamadı.');
    await api('/api/devices/me/message-key', { publicKey }, 'PUT');
    return { deviceId, publicKey };
  };

  const decryptMessagePacket = async (packet: any) => {
    if (packet.deviceEnvelope) {
      const deviceId = await getDeviceId();
      const publicKey = await SecureStore.getItemAsync(`nova_message_public_${deviceId}`);
      const secretKey = await SecureStore.getItemAsync(`nova_message_private_${deviceId}`);
      if (!publicKey || !secretKey) throw new Error('Bu cihazın mesaj anahtarı bulunamadı.');
      const clear = sodium.crypto_box_seal_open(unb64(packet.ciphertext), unb64(publicKey), unb64(secretKey));
      if (!clear) throw new Error('Cihaz mesaj zarfı açılamadı.');
      return sodium.to_string(clear);
    }
    const current = meRef.current;
    const secret = privateRef.current;
    if (!current || !secret) throw new Error('Eski mesajı açmak için hesap anahtarı gerekli.');
    const clear = sodium.crypto_box_seal_open(unb64(packet.ciphertext), unb64(current.publicKey), unb64(secret));
    if (!clear) throw new Error('Eski mesaj çözülemedi.');
    return sodium.to_string(clear);
  };

  const getNativeDevicePair = async () => {
    const deviceId = await getDeviceId();
    const publicKey = await SecureStore.getItemAsync(`nova_message_public_${deviceId}`);
    const privateKeyValue = await SecureStore.getItemAsync(`nova_message_private_${deviceId}`);
    if (!publicKey || !privateKeyValue) throw new Error('Cihaz mesaj anahtarı bulunamadı.');
    return { deviceId, publicKey: unb64(publicKey), privateKey: unb64(privateKeyValue) };
  };

  const getGroupDevices = async (members: GroupMember[]) => {
    await ensureDeviceMessageKey();
    const results = await Promise.all(members.map(member =>
      api(`/api/users/${encodeURIComponent(member.username)}/devices`, undefined, 'GET')
    ));
    const devices = results.flatMap(result => result.devices || []);
    if (!devices.length || devices.some((device: any) => !device.publicKey)) {
      throw new Error('Grup üyelerinden en az bir etkin cihaz mesaj anahtarını kaydetmemiş.');
    }
    return devices;
  };

  const getGroupEpochKey = async (groupId: string, epoch: number) => {
    const cacheKey = `${groupId}:${epoch}`;
    const cached = groupKeyCacheRef.current.get(cacheKey);
    if (cached) return cached;
    const wrapped = await api(`/api/groups/${encodeURIComponent(groupId)}/device-keys/${epoch}`, undefined, 'GET');
    let clear: Uint8Array | null;
    if (wrapped.deviceEnvelope) {
      const pair = await getNativeDevicePair();
      clear = sodium.crypto_box_seal_open(
        sodium.from_base64(wrapped.ciphertext, sodium.base64_variants.ORIGINAL),
        pair.publicKey,
        pair.privateKey
      );
    } else {
      const current = meRef.current;
      const secret = privateRef.current;
      if (!current || !secret) throw new Error('Eski grup anahtarı için hesap anahtarı bulunamadı.');
      clear = sodium.crypto_box_seal_open(
        sodium.from_base64(wrapped.ciphertext, sodium.base64_variants.ORIGINAL),
        unb64(current.publicKey),
        unb64(secret)
      );
    }
    if (!clear || clear.length !== sodium.crypto_secretbox_KEYBYTES) throw new Error('Grup anahtarı açılamadı.');
    groupKeyCacheRef.current.set(cacheKey, clear);
    return clear;
  };

  const rotateGroupKey = async (group: ActiveGroup, currentEpoch: number) => {
    const key = sodium.randombytes_buf(sodium.crypto_secretbox_KEYBYTES);
    const devices = await getGroupDevices(group.members);
    const envelopes = devices.map((device: any) => ({
      deviceId: device.id,
      ciphertext: b64(sodium.crypto_box_seal(key, unb64(device.publicKey)))
    }));
    const epoch = currentEpoch + 1;
    await api(`/api/groups/${encodeURIComponent(group.id)}/device-keys`, { epoch, envelopes });
    groupKeyCacheRef.current.set(`${group.id}:${epoch}`, key);
    return { key, epoch };
  };

  const decryptGroupEnvelope = async (groupId: string, packet: any) => {
    let clear: Uint8Array | null;
    if (packet.deviceEnvelope) {
      const pair = await getNativeDevicePair();
      clear = sodium.crypto_box_seal_open(
        sodium.from_base64(packet.ciphertext, sodium.base64_variants.ORIGINAL),
        pair.publicKey,
        pair.privateKey
      );
    } else {
      const current = meRef.current;
      const secret = privateRef.current;
      if (!current || !secret) throw new Error('Eski grup mesajı için hesap anahtarı bulunamadı.');
      clear = sodium.crypto_box_seal_open(
        sodium.from_base64(packet.ciphertext, sodium.base64_variants.ORIGINAL),
        unb64(current.publicKey),
        unb64(secret)
      );
    }
    if (!clear) throw new Error('Grup mesaj zarfı açılamadı.');
    if (!packet.keyEpoch) return sodium.to_string(clear);
    const payload = JSON.parse(sodium.to_string(clear));
    if (payload.v !== 2 || Number(payload.epoch) !== Number(packet.keyEpoch)) throw new Error('Grup mesaj anahtar dönemi uyuşmuyor.');
    const groupKey = await getGroupEpochKey(groupId, Number(packet.keyEpoch));
    const message = sodium.crypto_secretbox_open_easy(unb64(payload.ciphertext), unb64(payload.nonce), groupKey);
    if (!message) throw new Error('Grup mesajı çözülemedi.');
    return sodium.to_string(message);
  };

  const storeSession = async (newToken: string, user: User, secret: string) => {
    tokenRef.current = newToken;
    meRef.current = user;
    privateRef.current = secret;

    setToken(newToken);
    setMe(user);
    setPrivateKey(secret);

    await SecureStore.setItemAsync('nova_token', newToken);
    await SecureStore.setItemAsync(`nova_private_${user.username}`, secret);
  };

  const getHistoryKey = async (username: string) => {
    const storageKey = `nova_history_key_${username}`;
    let key = await SecureStore.getItemAsync(storageKey);

    if (!key) {
      const generatedKey = b64(sodium.randombytes_buf(sodium.crypto_secretbox_KEYBYTES));
      await SecureStore.setItemAsync(storageKey, generatedKey);
      key = generatedKey;
    }
    if (!key) throw new Error('Yerel geçmiş anahtarı oluşturulamadı.');
    return unb64(key);
  };

  const readHistory = async (other: string): Promise<ChatMessage[]> => {
    const current = meRef.current;
    if (!current) return [];

    const storageKey = `nova_history_${current.username}_${other}`;
    const raw = await AsyncStorage.getItem(storageKey);
    if (!raw) return [];

    try {
      const record = JSON.parse(raw);

      if (record?.v === 1 && record.nonce && record.cipher) {
        const clear = sodium.crypto_secretbox_open_easy(
          unb64(record.cipher),
          unb64(record.nonce),
          await getHistoryKey(current.username)
        );

        if (!clear) throw new Error('Yerel sohbet kaydı açılamadı.');
        return JSON.parse(sodium.to_string(clear));
      }

      const legacy = JSON.parse(raw) as ChatMessage[];
      await writeHistory(other, legacy);
      return legacy;
    } catch {
      throw new Error('Sohbet geçmişi okunamadı; yerel kayıt bozulmuş olabilir.');
    }
  };

  const writeHistory = async (other: string, list: ChatMessage[]) => {
    const current = meRef.current;
    if (!current) return;

    const nonce = sodium.randombytes_buf(sodium.crypto_secretbox_NONCEBYTES);
    const cipher = sodium.crypto_secretbox_easy(
      sodium.from_string(JSON.stringify(list.slice(-5000))),
      nonce,
      await getHistoryKey(current.username)
    );

    await AsyncStorage.setItem(
      `nova_history_${current.username}_${other}`,
      JSON.stringify({ v: 1, nonce: b64(nonce), cipher: b64(cipher) })
    );
  };

  const loadHistory = async (other: string) => {
    setMessages(await readHistory(other));
  };

  const saveMessage = async (other: string, item: ChatMessage) => {
    const current = meRef.current;
    if (!current) return;

    const list = await readHistory(other);

    if (!list.some(x => x.id === item.id)) {
      list.push(item);
      const latest = list.slice(-5000);
      await writeHistory(other, latest);

      if (peerRef.current?.username === other || (activeGroupRef.current && `group_${activeGroupRef.current.id}` === other)) setMessages(latest);
    }
  };

  const receivePacket = useCallback(async (packet: any) => {
    try {
      const current = meRef.current;
      if (!current || typeof packet.id !== 'string') return;

      if (packet.type === 'group_device_message' && packet.groupId) {
        const groupText = await decryptGroupEnvelope(packet.groupId, packet);
        const groupKey = `group_${packet.groupId}`;
        await saveMessage(groupKey, {
          id: packet.id,
          text: groupText,
          mine: packet.from === current.username,
          createdAt: packet.createdAt,
          sender: packet.from,
          keyEpoch: packet.keyEpoch
        });
        if (activeGroupRef.current?.id === packet.groupId && packet.from !== current.username) {
          await api(`/api/groups/${encodeURIComponent(packet.groupId)}/read`, {}, 'POST');
        }
        return;
      }

      const text = await decryptMessagePacket(packet);
      const conversation = packet.mine ? packet.to : packet.from;
      if (!conversation) throw new Error('Mesajın sohbet bilgisi eksik.');

      await saveMessage(conversation, {
        id: packet.id,
        text,
        mine: !!packet.mine,
        createdAt: packet.createdAt
      });

      if (!packet.mine) {
        if (wsRef.current?.readyState === WebSocket.OPEN) {
          wsRef.current.send(JSON.stringify({ type: 'ack', id: packet.id }));
        } else {
          await api(`/api/messages/${packet.id}/ack`, {}, 'POST');
        }
      }
    } catch (error: any) {
      console.warn('NOVA incoming message:', error?.message || error);
    }
  }, [api]);

  const syncPending = useCallback(async () => {
    if (!tokenRef.current || busyRef.current) return;

    busyRef.current = true;

    try {
      const result = await api('/api/messages/pending', undefined, 'GET');

      for (const item of result.messages || []) {
        await receivePacket({ ...item, from: item.sender });
      }
    } catch (error) {
      console.warn('NOVA sync:', error);
    } finally {
      busyRef.current = false;
    }
  }, [api, receivePacket]);

  const connectSocket = useCallback((sessionToken: string) => {
    if (!API) return;

    wsRef.current?.close();

    const socketUrl = API
      .replace(/^https:/, 'wss:')
      .replace(/^http:/, 'ws:') +
      `/ws?token=${encodeURIComponent(sessionToken)}`;

    const socket = new WebSocket(socketUrl);
    wsRef.current = socket;

    socket.onmessage = event => {
      try {
        const packet = JSON.parse(String(event.data));
        if (packet.type === 'message' || packet.type === 'group_device_message') void receivePacket(packet);
      } catch (error) {
        console.warn('NOVA socket packet:', error);
      }
    };

    socket.onopen = () => {
      void syncPending();
    };

    socket.onerror = () => {
      // Bağlantı yoksa sonraki eşitlemede bekleyen mesajlar alınır.
    };
  }, [receivePacket, syncPending]);

  useEffect(() => {
    let active = true;

    (async () => {
      await sodium.ready;

      const savedToken = await SecureStore.getItemAsync('nova_token');
      if (!savedToken || !active) return;

      try {
        const user = await api('/api/me', undefined, 'GET', savedToken);
        const key = await SecureStore.getItemAsync(`nova_private_${user.username}`);

        if (!key || !active) return;

        await storeSession(savedToken, user, key);
        await ensureDeviceMessageKey();
        connectSocket(savedToken);
      } catch {
        await SecureStore.deleteItemAsync('nova_token');
      }
    })();

    const timer = setInterval(() => {
      if (AppState.currentState === 'active') void syncPending();
    }, 12000);

    return () => {
      active = false;
      clearInterval(timer);
      wsRef.current?.close();
    };
  }, [api, connectSocket, syncPending]);

  const register = async () => {
    try {
      await sodium.ready;

      const kp = sodium.crypto_box_keypair();
      const recoveryBytes = sodium.randombytes_buf(32);
      const recoveryKey = b64(recoveryBytes);
      const nonce = sodium.randombytes_buf(sodium.crypto_secretbox_NONCEBYTES);

      const recoveryVault = JSON.stringify({
        nonce: b64(nonce),
        cipher: b64(sodium.crypto_secretbox_easy(kp.privateKey, nonce, recoveryBytes))
      });

      const deviceId = await getDeviceId();
      const passwordVault = await makePasswordVault(kp.privateKey, password);
      const result = await api('/api/register', {
        username: username.trim().toLowerCase(),
        password,
        publicKey: b64(kp.publicKey),
        deviceId,
        deviceName: getDeviceName(),
        recoveryKey,
        recoveryVault,
        passwordVault
      }, 'POST', '');

      await storeSession(result.token, result.user, b64(kp.privateKey));
      await ensureDeviceMessageKey();
      setRecoveryShown(recoveryKey);
      connectSocket(result.token);
    } catch (error: any) {
      Alert.alert('NOVA', error.message);
    }
  };

  const login = async () => {
    try {
      await sodium.ready;

      const deviceId = await getDeviceId();
      const result = await api('/api/login', {
        username: username.trim().toLowerCase(),
        password,
        deviceId,
        deviceName: getDeviceName()
      }, 'POST', '');

      let secret = await SecureStore.getItemAsync(`nova_private_${result.user.username}`);
      if (!secret && result.passwordVault) {
        try {
          secret = b64(await openPasswordVault(result.passwordVault, password));
        } catch {
          Alert.alert(
            'Kurtarma anahtarı gerekli',
            'Bu hesap eski parola kasası biçimini kullanıyor. Kurtarma sekmesinde kurtarma anahtarınızla bu cihazı açın.',
            [{ text: 'Kurtarma ekranı', onPress: () => setScreen('recover') }]
          );
          return;
        }
      }
      if (!secret) {
        Alert.alert('Özel anahtar bulunamadı', 'Bu cihazda hesap anahtarı yok. Kurtarma anahtarınızla devam edin.');
        setScreen('recover');
        return;
      }

      await storeSession(result.token, result.user, secret);
      await ensureDeviceMessageKey();
      connectSocket(result.token);
    } catch (error: any) {
      Alert.alert('NOVA', error.message);
    }
  };

  const recover = async () => {
    try {
      await sodium.ready;

      const name = username.trim().toLowerCase();

      const vaultData = await api(
        `/api/recovery-vault/${encodeURIComponent(name)}`,
        undefined,
        'GET',
        ''
      );

      const vault = JSON.parse(vaultData.recoveryVault);
      const recoveryBytes = unb64(recoveryKeyInput.trim());

      const privateBytes = sodium.crypto_secretbox_open_easy(
        unb64(vault.cipher),
        unb64(vault.nonce),
        recoveryBytes
      );

      if (!privateBytes) throw new Error('Kurtarma anahtarı yanlış.');

      const passwordVault = await makePasswordVault(privateBytes, newPassword);
      const deviceId = await getDeviceId();
      const result = await api('/api/recover', {
        username: name,
        recoveryKey: recoveryKeyInput.trim(),
        newPassword,
        passwordVault,
        deviceId,
        deviceName: getDeviceName()
      }, 'POST', '');

      await storeSession(result.token, result.user, b64(privateBytes));
      await ensureDeviceMessageKey();
      connectSocket(result.token);
      setScreen('login');

      Alert.alert('NOVA', 'Hesabın kurtarıldı ve bu cihazda oturum açıldı.');
    } catch (error: any) {
      Alert.alert('Hesap kurtarma', error.message);
    }
  };

  const openChat = async (name = target) => {
    try {
      const normalized = name.trim().replace(/^@/, '').toLowerCase();
      if (!normalized) return;

      const user = await api(
        `/api/users/${encodeURIComponent(normalized)}`,
        undefined,
        'GET'
      );

      if (user.username === meRef.current?.username) {
        throw new Error('Kendi hesabınla sohbet açamazsın.');
      }

      peerRef.current = user;
      activeGroupRef.current = null;
      setActiveGroup(null);
      setPeer(user);
      setTarget(user.username);

      await loadHistory(user.username);
      const remote = await api(`/api/conversations/${encodeURIComponent(user.username)}/messages`, undefined, 'GET');
      for (const item of remote.messages || []) {
        try {
          const text = await decryptMessagePacket(item);
          await saveMessage(user.username, {
            id: item.id,
            text,
            mine: !!item.mine,
            createdAt: item.createdAt
          });
        } catch (error: any) {
          console.warn('NOVA history item:', error?.message || error);
        }
      }
      await syncPending();
    } catch (error: any) {
      Alert.alert('NOVA', error.message);
    }
  };

  const loadGroups = useCallback(async () => {
    if (!tokenRef.current) return;
    try {
      const result = await api('/api/groups', undefined, 'GET');
      setGroups(result.groups || []);
    } catch (error: any) {
      console.warn('NOVA groups:', error?.message || error);
    }
  }, [api]);

  const createGroup = async () => {
    try {
      const name = groupNameDraft.trim();
      if (name.length < 2) throw new Error('Grup adı en az 2 karakter olmalı.');
      const members = groupMembersDraft.split(/[\s,;]+/).map(value => value.trim().replace(/^@/, '').toLowerCase()).filter(Boolean);
      const result = await api('/api/groups', { name, members });
      setGroupNameDraft('');
      setGroupMembersDraft('');
      await loadGroups();
      await openGroup(result.id);
    } catch (error: any) {
      Alert.alert('Grup oluşturulamadı', error?.message || 'İşlem başarısız.');
    }
  };

  const addGroupMember = async () => {
    const group = activeGroupRef.current;
    const username = groupMemberAddDraft.trim().replace(/^@/, '').toLowerCase();
    if (!group || group.role !== 'admin' || !username) return;
    try {
      await api(`/api/groups/${encodeURIComponent(group.id)}/members`, { username });
      setGroupMemberAddDraft('');
      await loadGroups();
      await openGroup(group.id);
    } catch (error: any) {
      Alert.alert('Üye eklenemedi', error?.message || 'İşlem başarısız.');
    }
  };

  const removeGroupMember = async (username: string) => {
    const group = activeGroupRef.current;
    if (!group || group.role !== 'admin' || username === meRef.current?.username) return;
    Alert.alert('Grup üyesini çıkar', `@${username} gruptan çıkarılsın mı? Grup anahtarı yenilenecek.`, [
      { text: 'Vazgeç', style: 'cancel' },
      { text: 'Çıkar', style: 'destructive', onPress: () => {
        void (async () => {
          try {
            await api(`/api/groups/${encodeURIComponent(group.id)}/members/${encodeURIComponent(username)}`, {}, 'DELETE');
            await loadGroups();
            await openGroup(group.id);
          } catch (error: any) {
            Alert.alert('Üye çıkarılamadı', error?.message || 'İşlem başarısız.');
          }
        })();
      } }
    ]);
  };

  const openGroup = async (groupId: string) => {
    try {
      const detail = await api(`/api/groups/${encodeURIComponent(groupId)}`, undefined, 'GET');
      const group: ActiveGroup = { ...detail.group, members: detail.members || [] };
      activeGroupRef.current = group;
      setActiveGroup(group);
      peerRef.current = null;
      setPeer(null);
      setTarget('');
      setMessages([]);
      setDraft('');

      let keyState = await api(`/api/groups/${encodeURIComponent(groupId)}/device-keys/current`, undefined, 'GET');
      if (keyState.rotationRequired) {
        if (group.role !== 'admin') throw new Error('Grup yöneticisinin tüm etkin cihazlara yeni grup anahtarı dağıtması bekleniyor.');
        const rotated = await rotateGroupKey(group, Number(keyState.keyEpoch || 0));
        keyState = { keyEpoch: rotated.epoch, rotationRequired: false, ciphertext: null };
      } else if (keyState.ciphertext) {
        await getGroupEpochKey(groupId, Number(keyState.keyEpoch));
      } else {
        throw new Error('Bu cihaz için grup anahtarı bulunamadı.');
      }
      group.keyEpoch = Number(keyState.keyEpoch);
      activeGroupRef.current = group;
      setActiveGroup(group);

      const remote = await api(`/api/groups/${encodeURIComponent(groupId)}/device-messages`, undefined, 'GET');
      const historyKey = `group_${groupId}`;
      for (const item of remote.messages || []) {
        try {
          const text = await decryptGroupEnvelope(groupId, item);
          await saveMessage(historyKey, {
            id: item.id,
            text,
            mine: !!item.mine,
            createdAt: item.createdAt,
            sender: item.sender,
            keyEpoch: item.keyEpoch
          });
        } catch (error: any) {
          console.warn('NOVA group history:', error?.message || error);
        }
      }
      setMessages(await readHistory(historyKey));
      await api(`/api/groups/${encodeURIComponent(groupId)}/read`, {}, 'POST');
    } catch (error: any) {
      Alert.alert('Grup açılamadı', error?.message || 'İşlem başarısız.');
    }
  };

  useEffect(() => {
    if (me) void loadGroups();
    else setGroups([]);
  }, [me, loadGroups]);

  useEffect(() => {
    const acceptLink = (rawUrl: string) => {
      try {
        const parsed = new URL(rawUrl);
        let usernameFromLink = '';

        if (parsed.protocol === 'nova:' && parsed.hostname === 'user') {
          usernameFromLink = decodeURIComponent(
            parsed.pathname.replace(/^\//, '')
          ).trim();
        } else if (parsed.protocol === 'https:' && parsed.pathname.startsWith('/u/')) {
          usernameFromLink = decodeURIComponent(parsed.pathname.slice(3)).trim();
        }

        if (usernameFromLink) setPendingDeepLink(usernameFromLink);
      } catch {
        // Geçersiz bağlantı yok sayılır.
      }
    };

    void Linking.getInitialURL().then(url => {
      if (url) acceptLink(url);
    });

    const subscription = Linking.addEventListener('url', event => {
      acceptLink(event.url);
    });

    return () => subscription.remove();
  }, []);

  useEffect(() => {
    if (me && pendingDeepLink) {
      const name = pendingDeepLink;
      setPendingDeepLink('');
      setTarget(name);
      void openChat(name);
    }
  }, [me, pendingDeepLink]);

  const toggleVoiceRecording = async () => {
    try {
      if (recorderState.isRecording) {
        const duration = recorderState.durationMillis || 0;
        await audioRecorder.stop();
        const uri = audioRecorder.uri;
        if (!uri) throw new Error('Ses kaydı dosyası oluşturulamadı.');
        if (duration > 120_000) throw new Error('Sesli mesaj en fazla 2 dakika olabilir.');
        const recording = new File(uri);
        const bytes = await recording.bytes();
        await setAudioModeAsync({ playsInSilentMode: true, allowsRecording: false });
        await sendEncryptedFile({
          uri,
          name: 'nova-voice-' + Date.now() + '.m4a',
          mimeType: 'audio/mp4',
          bytes
        }, 'audio');
      } else {
        const permission = await AudioModule.requestRecordingPermissionsAsync();
        if (!permission.granted) throw new Error('Sesli mesaj için mikrofon izni gerekli.');
        await setAudioModeAsync({ playsInSilentMode: true, allowsRecording: true });
        await audioRecorder.prepareToRecordAsync();
        audioRecorder.record();
      }
    } catch (error: any) {
      Alert.alert('Sesli mesaj', error?.message || 'Ses kaydı başarısız.');
    }
  };

  const send = async () => {
    try {
      const currentPeer = peerRef.current;
      const currentGroup = activeGroupRef.current;
      const current = meRef.current;
      const text = draft.trim();

      if (!current || !text) return;

      if (currentGroup) {
        const epoch = Number(currentGroup.keyEpoch || 0);
        const groupKey = groupKeyCacheRef.current.get(`${currentGroup.id}:${epoch}`);
        if (!groupKey || !epoch) throw new Error('Grup anahtarı yüklenmedi. Sohbeti yeniden açın.');
        const devices = await getGroupDevices(currentGroup.members);
        const nonce = sodium.randombytes_buf(sodium.crypto_secretbox_NONCEBYTES);
        const payload = sodium.from_string(JSON.stringify({
          v: 2,
          epoch,
          nonce: b64(nonce),
          ciphertext: b64(sodium.crypto_secretbox_easy(sodium.from_string(text), nonce, groupKey))
        }));
        const envelopes = devices.map((device: any) => ({
          deviceId: device.id,
          ciphertext: b64(sodium.crypto_box_seal(payload, unb64(device.publicKey)))
        }));
        const result = await api(`/api/groups/${encodeURIComponent(currentGroup.id)}/device-messages`, { envelopes });
        await saveMessage(`group_${currentGroup.id}`, {
          id: result.id,
          text,
          mine: true,
          createdAt: result.createdAt,
          sender: current.username,
          keyEpoch: result.keyEpoch || epoch
        });
        setDraft('');
        return;
      }

      if (!currentPeer) return;
      await ensureDeviceMessageKey();
      const [recipientDevices, senderDevices] = await Promise.all([
        api(`/api/users/${encodeURIComponent(currentPeer.username)}/devices`, undefined, 'GET'),
        api(`/api/users/${encodeURIComponent(current.username)}/devices`, undefined, 'GET')
      ]);
      if ([...(recipientDevices.devices || []), ...(senderDevices.devices || [])].some((device: any) => !device.publicKey)) {
        throw new Error('Gönderenin veya alıcının etkin cihazlarından birinde mesaj anahtarı yok.');
      }
      const plain = sodium.from_string(text);
      const recipientEnvelopes = recipientDevices.devices.map((device: any) => ({
        deviceId: device.id,
        ciphertext: b64(sodium.crypto_box_seal(plain, unb64(device.publicKey)))
      }));
      const senderEnvelopes = senderDevices.devices.map((device: any) => ({
        deviceId: device.id,
        ciphertext: b64(sodium.crypto_box_seal(plain, unb64(device.publicKey)))
      }));
      const result = await api('/api/messages/device-envelopes', {
        to: currentPeer.username,
        recipientEnvelopes,
        senderEnvelopes
      });

      await saveMessage(currentPeer.username, {
        id: result.id,
        text,
        mine: true,
        createdAt: result.createdAt
      });

      setDraft('');
    } catch (error: any) {
      Alert.alert('Mesaj gönderilemedi', error.message);
    }
  };

  const sendEncryptedFile = async (
    uri: string,
    name: string,
    mimeType: string,
    mediaType: 'image' | 'video' | 'document' | 'audio'
  ) => {
    const currentPeer = peerRef.current;
    const currentGroup = activeGroupRef.current;
    const current = meRef.current;
    if ((!currentPeer && !currentGroup) || !current) throw new Error('Önce bir sohbet açın.');
    await sodium.ready;
    await ensureDeviceMessageKey();

    const localFile = new File(uri);
    if (!localFile.exists || localFile.size <= 0) throw new Error('Dosya okunamadı.');
    if (localFile.size > 7 * 1024 * 1024) throw new Error('Bu sürümde dosya en fazla 7 MB olabilir.');
    const clearBytes = await localFile.bytes();
    const attachmentId = createUuid();
    const key = sodium.randombytes_buf(sodium.crypto_aead_xchacha20poly1305_ietf_KEYBYTES);
    const nonce = sodium.randombytes_buf(sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
    const encrypted = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
      clearBytes, sodium.from_string(attachmentId), null, nonce, key
    );
    let uploadedId = '';
    try {
      const uploaded = await api('/api/media/encrypted', {
        id: attachmentId,
        ciphertext: sodium.to_base64(encrypted, sodium.base64_variants.ORIGINAL),
        mimeType: mimeType || 'application/octet-stream'
      });
      uploadedId = uploaded.id;
      const payload = {
        v: 2, alg: 'xchacha20poly1305-ietf', type: mediaType, attachmentId,
        key: b64(key), nonce: b64(nonce),
        mimeType: mimeType || 'application/octet-stream', name: name || 'nova-file'
      };
      if (currentGroup) {
        const epoch = Number(currentGroup.keyEpoch || 0);
        const groupKey = groupKeyCacheRef.current.get(`${currentGroup.id}:${epoch}`);
        if (!groupKey || !epoch) throw new Error('Grup anahtarı yüklenmedi. Sohbeti yeniden açın.');
        const groupDevices = await getGroupDevices(currentGroup.members);
        const groupNonce = sodium.randombytes_buf(sodium.crypto_secretbox_NONCEBYTES);
        const groupPayload = sodium.from_string(JSON.stringify({
          v: 2,
          epoch,
          nonce: b64(groupNonce),
          ciphertext: b64(sodium.crypto_secretbox_easy(sodium.from_string(JSON.stringify(payload)), groupNonce, groupKey))
        }));
        const envelopes = groupDevices.map((device: any) => ({
          deviceId: device.id,
          ciphertext: b64(sodium.crypto_box_seal(groupPayload, unb64(device.publicKey)))
        }));
        const sent = await api(`/api/groups/${encodeURIComponent(currentGroup.id)}/device-messages`, {
          envelopes,
          attachmentIds: [attachmentId]
        });
        await saveMessage(`group_${currentGroup.id}`, {
          id: sent.id,
          text: JSON.stringify(payload),
          mine: true,
          createdAt: sent.createdAt,
          sender: current.username,
          keyEpoch: sent.keyEpoch || epoch
        });
        return;
      }
      if (!currentPeer) throw new Error('Bire bir sohbet bulunamadı.');
      const [recipientDevices, senderDevices] = await Promise.all([
        api(`/api/users/${encodeURIComponent(currentPeer.username)}/devices`, undefined, 'GET'),
        api(`/api/users/${encodeURIComponent(current.username)}/devices`, undefined, 'GET')
      ]);
      const allDevices = [...(recipientDevices.devices || []), ...(senderDevices.devices || [])];
      if (!allDevices.length || allDevices.some((device: any) => !device.publicKey)) {
        throw new Error('Gönderenin veya alıcının etkin cihazlarından birinde mesaj anahtarı yok.');
      }
      const plain = sodium.from_string(JSON.stringify(payload));
      const recipientEnvelopes = recipientDevices.devices.map((device: any) => ({
        deviceId: device.id,
        ciphertext: b64(sodium.crypto_box_seal(plain, unb64(device.publicKey)))
      }));
      const senderEnvelopes = senderDevices.devices.map((device: any) => ({
        deviceId: device.id,
        ciphertext: b64(sodium.crypto_box_seal(plain, unb64(device.publicKey)))
      }));
      const sent = await api('/api/messages/device-envelopes', {
        to: currentPeer.username, recipientEnvelopes, senderEnvelopes, attachmentIds: [attachmentId]
      });
      await saveMessage(currentPeer.username, {
        id: sent.id, text: JSON.stringify(payload), mine: true, createdAt: sent.createdAt
      });
    } catch (error) {
      if (uploadedId) {
        try { await api(`/api/media/encrypted/${encodeURIComponent(uploadedId)}`, {}, 'DELETE'); } catch {}
      }
      throw error;
    } finally {
      sodium.memzero(key);
    }
  };

  const pickMedia = async () => {
    try {
      const permission = await ImagePicker.requestMediaLibraryPermissionsAsync();
      if (!permission.granted) throw new Error('Medya kitaplığı izni verilmedi.');
      const result = await ImagePicker.launchImageLibraryAsync({
        mediaTypes: ['images', 'videos'], allowsEditing: false, quality: 1, videoMaxDuration: 30
      });
      if (result.canceled || !result.assets[0]) return;
      const asset = result.assets[0];
      const file = new File(asset.uri);
      const mediaType = asset.type === 'video' ? 'video' : 'image';
      if (mediaType === 'video' && asset.duration && asset.duration > 30000) {
        throw new Error('Bu sürümde en fazla 30 saniyelik video gönderebilirsiniz.');
      }
      await sendEncryptedFile(asset.uri, asset.fileName || file.name, asset.mimeType || file.type || 'application/octet-stream', mediaType);
    } catch (error: any) {
      Alert.alert('Medya gönderilemedi', error?.message || 'Dosya seçimi başarısız.');
    }
  };

  const pickDocument = async () => {
    try {
      const result = await DocumentPicker.getDocumentAsync({ type: '*/*', copyToCacheDirectory: true, multiple: false });
      if (result.canceled || !result.assets[0]) return;
      const asset = result.assets[0];
      await sendEncryptedFile(asset.uri, asset.name, asset.mimeType || 'application/octet-stream', 'document');
    } catch (error: any) {
      Alert.alert('Belge gönderilemedi', error?.message || 'Dosya seçimi başarısız.');
    }
  };

  const pickAttachment = () => Alert.alert('Dosya ekle', 'Paylaşmak istediğiniz içeriği seçin.', [
    { text: 'Fotoğraf / Video', onPress: () => { void pickMedia(); } },
    { text: 'Belge', onPress: () => { void pickDocument(); } },
    { text: 'İptal', style: 'cancel' }
  ]);

  const logout = async () => {
    try {
      await api('/api/logout');
    } catch {
      // Oturum sunucuda zaten kapanmış olabilir.
    }

    wsRef.current?.close();
    await SecureStore.deleteItemAsync('nova_token');

    tokenRef.current = '';
    meRef.current = null;
    privateRef.current = '';
    peerRef.current = null;
    activeGroupRef.current = null;
    for (const key of groupKeyCacheRef.current.values()) sodium.memzero(key);
    groupKeyCacheRef.current.clear();

    setToken('');
    setMe(null);
    setPrivateKey('');
    setPeer(null);
    setActiveGroup(null);
    setGroups([]);
    setMessages([]);
    setPassword('');
  };

  if (recoveryShown) {
    return (
      <View style={s.root}>
        <Text style={s.logo}>NOVA</Text>
        <Text style={s.title}>Kurtarma anahtarın</Text>
        <Text style={s.body}>
          Bu anahtarı güvenli bir yere yaz. Telefonunu kaybedersen hesabını ve şifreleme anahtarını kurtarmak için gerekecek. Bu anahtar tekrar gösterilemez.
        </Text>
        <View style={s.keyBox}>
          <Text selectable style={s.keyText}>{recoveryShown}</Text>
        </View>
        <Pressable
          style={s.button}
          onPress={() => {
            setRecoveryShown('');
            Alert.alert('NOVA', 'Anahtarı güvenli bir yere kaydettiğinden emin ol.');
          }}
        >
          <Text style={s.buttonText}>Kaydettim, devam et</Text>
        </Pressable>
      </View>
    );
  }

  if (!me) {
    return (
      <KeyboardAvoidingView
        style={s.root}
        behavior={Platform.OS === 'ios' ? 'padding' : undefined}
      >
        <Text style={s.logo}>NOVA</Text>
        <Text style={s.tagline}>Telefon numarası yok. E-posta yok.</Text>

        <View style={s.tabs}>
          <Text onPress={() => setScreen('login')} style={[s.tab, screen === 'login' && s.activeTab]}>Giriş</Text>
          <Text onPress={() => setScreen('register')} style={[s.tab, screen === 'register' && s.activeTab]}>Hesap oluştur</Text>
          <Text onPress={() => setScreen('recover')} style={[s.tab, screen === 'recover' && s.activeTab]}>Kurtarma</Text>
        </View>

        <TextInput
          style={s.input}
          placeholder="Kullanıcı adı"
          autoCapitalize="none"
          autoCorrect={false}
          value={username}
          onChangeText={setUsername}
        />

        {screen !== 'recover' ? (
          <TextInput
            style={s.input}
            placeholder="Şifre (en az 12 karakter)"
            secureTextEntry
            value={password}
            onChangeText={setPassword}
          />
        ) : (
          <>
            <TextInput
              style={s.input}
              placeholder="Kurtarma anahtarı"
              autoCapitalize="none"
              value={recoveryKeyInput}
              onChangeText={setRecoveryKeyInput}
            />
            <TextInput
              style={s.input}
              placeholder="Yeni şifre (en az 12 karakter)"
              secureTextEntry
              value={newPassword}
              onChangeText={setNewPassword}
            />
          </>
        )}

        <Pressable
          style={s.button}
          onPress={screen === 'register' ? register : screen === 'recover' ? recover : login}
        >
          <Text style={s.buttonText}>
            {screen === 'register' ? 'Hesap oluştur' : screen === 'recover' ? 'Hesabı kurtar' : 'Giriş yap'}
          </Text>
        </Pressable>

        <Text style={s.note}>
          Kullanıcı adı 3–24 karakter; şifre en az 12 karakter olmalıdır.
        </Text>
      </KeyboardAvoidingView>
    );
  }

  return (
    <KeyboardAvoidingView
      style={s.root}
      behavior={Platform.OS === 'ios' ? 'padding' : undefined}
    >
      <View style={s.top}>
        <View>
          <Text style={s.logo}>NOVA</Text>
          <Text style={s.small}>@{me.username}</Text>
        </View>
        <Pressable onPress={logout}>
          <Text style={s.logout}>Çıkış</Text>
        </Pressable>
      </View>

      <View style={s.shareRow}>
        <Text style={s.small}>Kişisel bağlantın hazır</Text>
        <Pressable
          onPress={() => Share.share({
            message: `NOVA'da benimle sohbet et: ${APP_LINK_BASE ? `${APP_LINK_BASE}/u/${me?.username}` : `nova://user/${me?.username}`}`
          })}
        >
          <Text style={s.link}>Bağlantıyı paylaş</Text>
        </Pressable>
      </View>

      <View style={s.searchRow}>
        <TextInput
          style={[s.input, { flex: 1, marginBottom: 0 }]}
          placeholder="Kullanıcı adıyla sohbet bul"
          autoCapitalize="none"
          value={target}
          onChangeText={setTarget}
        />
        <Pressable style={s.smallButton} onPress={() => openChat()}>
          <Text style={s.buttonText}>Aç</Text>
        </Pressable>
      </View>

      <View style={s.groupPanel}>
        <Text style={s.small}>Gruplar</Text>
        <ScrollView horizontal showsHorizontalScrollIndicator={false} contentContainerStyle={s.groupList}>
          {groups.map(group => (
            <Pressable key={group.id} style={s.groupChip} onPress={() => { void openGroup(group.id); }}>
              <Text style={s.groupChipText}>{group.name}</Text>
              <Text style={s.groupChipMeta}>{group.memberCount || ''} üye</Text>
            </Pressable>
          ))}
        </ScrollView>
        <TextInput
          style={[s.input, { marginBottom: 8 }]}
          placeholder="Yeni grup adı"
          value={groupNameDraft}
          onChangeText={setGroupNameDraft}
        />
        <TextInput
          style={[s.input, { marginBottom: 8 }]}
          placeholder="Üye kullanıcı adları (virgülle ayır)"
          autoCapitalize="none"
          value={groupMembersDraft}
          onChangeText={setGroupMembersDraft}
        />
        <Pressable style={s.groupCreateButton} onPress={() => { void createGroup(); }}>
          <Text style={s.buttonText}>Grup oluştur</Text>
        </Pressable>
      </View>

      {activeGroup ? (
        <>
          <Text style={s.heading}>{activeGroup.name} · {activeGroup.members.length} üye</Text>
          {activeGroup.role === 'admin' ? (
            <View style={s.groupMemberAdmin}>
              <TextInput
                style={[s.input, { flex: 1, marginBottom: 0 }]}
                placeholder="Yeni üye kullanıcı adı"
                autoCapitalize="none"
                value={groupMemberAddDraft}
                onChangeText={setGroupMemberAddDraft}
              />
              <Pressable style={s.smallButton} onPress={() => { void addGroupMember(); }}>
                <Text style={s.buttonText}>Ekle</Text>
              </Pressable>
            </View>
          ) : null}
          <ScrollView horizontal showsHorizontalScrollIndicator={false} contentContainerStyle={s.groupMemberList}>
            {activeGroup.members.map(member => (
              <View key={member.username} style={s.groupMemberChip}>
                <Text style={s.groupMemberName}>@{member.username}{member.role === 'admin' ? ' · yönetici' : ''}</Text>
                {activeGroup.role === 'admin' && member.username !== me?.username ? (
                  <Pressable onPress={() => removeGroupMember(member.username)}>
                    <Text style={s.groupRemoveText}>Çıkar</Text>
                  </Pressable>
                ) : null}
              </View>
            ))}
          </ScrollView>
          <ScrollView style={s.chat} contentContainerStyle={{ paddingBottom: 12 }}>
            {messages.map(item => {
              const media = parseMediaPayload(item.text);
              const legacyMedia = !media && isLegacyMediaPayload(item.text);
              return (
                <View key={item.id} style={[s.bubble, item.mine ? s.mine : s.theirs]}>
                  {!item.mine && item.sender ? <Text style={s.groupSender}>{item.sender}</Text> : null}
                  {media
                    ? <MediaBubble payload={media} token={token} />
                    : legacyMedia
                      ? <Text style={s.mediaHint}>Bu eski medya biçimi web istemcisinde açılabilir.</Text>
                      : <Text style={s.messageText}>{item.text}</Text>}
                </View>
              );
            })}
          </ScrollView>
          <View style={s.sendRow}>
            <Pressable style={s.smallButton} onPress={pickAttachment}>
              <Text style={s.buttonText}>＋</Text>
            </Pressable>
            <Pressable style={s.smallButton} onPress={() => { void toggleVoiceRecording(); }}>
              <Text style={s.buttonText}>{recorderState.isRecording ? '■' : '🎙️'}</Text>
            </Pressable>
            <TextInput
              style={[s.input, { flex: 1, marginBottom: 0 }]}
              placeholder="Gruba mesaj yaz"
              value={draft}
              onChangeText={setDraft}
              multiline
            />
            <Pressable style={s.smallButton} onPress={send}>
              <Text style={s.buttonText}>Gönder</Text>
            </Pressable>
          </View>
        </>
      ) : peer ? (
        <>
          <Text style={s.heading}>@{peer.username}</Text>
          <ScrollView
            style={s.chat}
            contentContainerStyle={{ paddingBottom: 12 }}
          >
            {messages.map(item => {
              const media = parseMediaPayload(item.text);
              const legacyMedia = !media && isLegacyMediaPayload(item.text);
              return (
                <View key={item.id} style={[s.bubble, item.mine ? s.mine : s.theirs]}>
                  {media
                    ? <MediaBubble payload={media} token={token} />
                    : legacyMedia
                      ? <Text style={s.mediaHint}>Bu eski medya biçimi web istemcisinde açılabilir.</Text>
                      : <Text style={s.messageText}>{item.text}</Text>}
                </View>
              );
            })}
          </ScrollView>

          <View style={s.sendRow}>
            <Pressable style={s.smallButton} onPress={pickAttachment}>
              <Text style={s.buttonText}>＋</Text>
            </Pressable>
            <Pressable style={s.smallButton} onPress={() => { void toggleVoiceRecording(); }}>
              <Text style={s.buttonText}>{recorderState.isRecording ? '■' : '🎙️'}</Text>
            </Pressable>
            <TextInput
              style={[s.input, { flex: 1, marginBottom: 0 }]}
              placeholder="Mesaj yaz"
              value={draft}
              onChangeText={setDraft}
              multiline
            />
            <Pressable style={s.smallButton} onPress={send}>
              <Text style={s.buttonText}>Gönder</Text>
            </Pressable>
          </View>
        </>
      ) : (
        <View style={s.empty}>
          <Text style={s.body}>Sohbet başlatmak için kullanıcı adını yaz.</Text>
        </View>
      )}

      <Text style={s.note}>
        Mesajlar cihazında saklanır. Teslim edilmemiş şifreli mesajlar alıcı teslim alana kadar sunucuda bekler.
      </Text>
    </KeyboardAvoidingView>
  );
}

const s = StyleSheet.create({
  root: {
    flex: 1,
    backgroundColor: '#f5f6fa',
    padding: 22,
    paddingTop: Platform.OS === 'ios' ? 68 : 42
  },
  logo: {
    fontSize: 36,
    fontWeight: '900',
    color: '#5268ee',
    letterSpacing: 1
  },
  tagline: { color: '#687086', marginBottom: 24 },
  title: {
    fontSize: 23,
    fontWeight: '800',
    marginVertical: 18,
    color: '#202438'
  },
  body: { color: '#5d6478', lineHeight: 22 },
  tabs: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    marginBottom: 14
  },
  tab: {
    paddingVertical: 10,
    color: '#687086',
    fontWeight: '600'
  },
  activeTab: {
    color: '#5268ee',
    borderBottomWidth: 2,
    borderBottomColor: '#5268ee'
  },
  input: {
    backgroundColor: '#fff',
    borderWidth: 1,
    borderColor: '#dfe3ed',
    borderRadius: 12,
    padding: 14,
    marginBottom: 10,
    color: '#202438'
  },
  button: {
    backgroundColor: '#5268ee',
    padding: 15,
    borderRadius: 12,
    alignItems: 'center',
    marginTop: 8
  },
  buttonText: { color: '#fff', fontWeight: '800' },
  note: {
    color: '#8a90a1',
    fontSize: 11,
    marginTop: 18,
    lineHeight: 17
  },
  keyBox: {
    backgroundColor: '#fff',
    borderRadius: 12,
    padding: 16,
    borderWidth: 1,
    borderColor: '#dfe3ed',
    marginVertical: 18
  },
  keyText: { color: '#202438', fontSize: 16, fontWeight: '700' },
  top: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center'
  },
  small: { color: '#687086', fontSize: 13 },
  logout: { color: '#d34d4d', fontWeight: '700', padding: 10 },
  shareRow: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    paddingVertical: 12
  },
  link: { color: '#5268ee', fontWeight: '700' },
  groupPanel: {
    backgroundColor: '#fff',
    borderRadius: 12,
    padding: 10,
    marginTop: 12,
    marginBottom: 8,
    borderWidth: 1,
    borderColor: '#e1e5ef'
  },
  groupList: { gap: 8, paddingVertical: 8 },
  groupChip: { backgroundColor: '#edf0ff', borderRadius: 10, paddingHorizontal: 12, paddingVertical: 8, minWidth: 100 },
  groupChipText: { color: '#28345e', fontWeight: '800' },
  groupChipMeta: { color: '#687086', fontSize: 11, marginTop: 2 },
  groupCreateButton: { backgroundColor: '#5268ee', padding: 11, borderRadius: 10, alignItems: 'center' },
  groupSender: { color: '#5268ee', fontSize: 11, fontWeight: '800', marginBottom: 4 },
  groupMemberAdmin: { flexDirection: 'row', gap: 8, alignItems: 'center', marginTop: 8 },
  groupMemberList: { gap: 8, paddingVertical: 8 },
  groupMemberChip: { flexDirection: 'row', alignItems: 'center', gap: 8, backgroundColor: '#f1f3f8', borderRadius: 10, paddingHorizontal: 10, paddingVertical: 7 },
  groupMemberName: { color: '#4b5367', fontSize: 11, fontWeight: '700' },
  groupRemoveText: { color: '#bd3544', fontSize: 11, fontWeight: '800' },

  searchRow: { flexDirection: 'row', gap: 8, alignItems: 'center' },
  smallButton: {
    backgroundColor: '#5268ee',
    borderRadius: 11,
    paddingHorizontal: 17,
    paddingVertical: 14,
    marginBottom: 10
  },
  heading: {
    fontSize: 19,
    fontWeight: '800',
    color: '#202438',
    marginVertical: 10
  },
  chat: {
    flex: 1,
    backgroundColor: '#edf0f7',
    borderRadius: 14,
    padding: 10
  },
  bubble: {
    maxWidth: '85%',
    padding: 11,
    borderRadius: 13,
    marginVertical: 4
  },
  mine: { alignSelf: 'flex-end', backgroundColor: '#dce2ff' },
  theirs: { alignSelf: 'flex-start', backgroundColor: '#fff' },
  mediaHint: { color: '#687086', padding: 10, fontSize: 12 },
  mediaError: { color: '#a12c2c', padding: 10, fontSize: 12 },
  mediaImage: { width: 240, height: 240, borderRadius: 10, backgroundColor: '#e9edf5' },
  mediaOpen: { padding: 12, borderRadius: 9, backgroundColor: '#e5eafa' },
  mediaOpenText: { color: '#5268ee', fontWeight: '700' },
  audioBubble: { flexDirection: 'row', alignItems: 'center', gap: 8, minWidth: 180, flexWrap: 'wrap' },
  audioControl: { backgroundColor: '#e8f4f1', borderRadius: 9, paddingHorizontal: 10, paddingVertical: 7 },
  audioControlText: { color: '#087e72', fontWeight: '800', fontSize: 12 },
  audioName: { color: '#596275', fontSize: 11, maxWidth: 180 },

  messageText: { color: '#202438', fontSize: 15 },
  sendRow: {
    flexDirection: 'row',
    gap: 8,
    alignItems: 'flex-end',
    marginTop: 10
  },
  empty: { flex: 1, alignItems: 'center', justifyContent: 'center' }
});
