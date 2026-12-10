import { safeApiFetchJson } from './safeApi';

export function urlBase64ToUint8Array(base64String: string): Uint8Array {
  const padding = '='.repeat((4 - (base64String.length % 4)) % 4);
  const base64 = (base64String + padding).replace(/-/g, '+').replace(/_/g, '/');
  const rawData = atob(base64);
  const outputArray = new Uint8Array(rawData.length);
  for (let i = 0; i < rawData.length; ++i) {
    outputArray[i] = rawData.charCodeAt(i);
  }
  return outputArray;
}

export async function isWebPushSupported(): Promise<boolean> {
  return (
    typeof window !== 'undefined' &&
    'serviceWorker' in navigator &&
    'PushManager' in window &&
    'Notification' in window
  );
}

export async function getExistingWebPushSubscription(): Promise<PushSubscription | null> {
  if (!(await isWebPushSupported())) return null;
  try {
    const reg = await navigator.serviceWorker.ready;
    return await reg.pushManager.getSubscription();
  } catch {
    return null;
  }
}

export async function subscribeWebPush(): Promise<{ ok: boolean; error?: string }> {
  if (!(await isWebPushSupported())) {
    return { ok: false, error: 'Notifications push 24/7 non supportées sur ce navigateur.' };
  }
  const perm = await Notification.requestPermission();
  if (perm !== 'granted') {
    return { ok: false, error: 'Autorisation de notification refusée.' };
  }

  const keyRes = await safeApiFetchJson<{ configured?: boolean; publicKey?: string }>(
    '/api/push/vapid-public-key',
    { method: 'GET', requireSession: false }
  );
  if (!keyRes.ok || !keyRes.data?.configured || !keyRes.data.publicKey) {
    return { ok: false, error: 'Clé push serveur non configurée.' };
  }

  try {
    const reg = await navigator.serviceWorker.ready;
    let sub = await reg.pushManager.getSubscription();
    if (!sub) {
      const appServerKey = urlBase64ToUint8Array(keyRes.data.publicKey);
      sub = await reg.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: appServerKey.buffer as ArrayBuffer,
      });
    }
    const json = sub.toJSON();
    const saveRes = await safeApiFetchJson('/api/push/subscribe', {
      method: 'POST',
      requireSession: true,
      body: { subscription: json },
    });
    if (!saveRes.ok) {
      return { ok: false, error: saveRes.error || 'Enregistrement push refusé.' };
    }
    return { ok: true };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Erreur d’activation push.',
    };
  }
}

export async function unsubscribeWebPush(): Promise<{ ok: boolean }> {
  const existing = await getExistingWebPushSubscription();
  if (!existing) return { ok: true };
  const endpoint = existing.endpoint;
  try {
    await existing.unsubscribe();
  } catch {
    // ignore local unsubscribe failure
  }
  await safeApiFetchJson('/api/push/unsubscribe', {
    method: 'POST',
    requireSession: true,
    body: { endpoint },
  });
  return { ok: true };
}
