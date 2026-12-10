# Vigilys — Sécurité & Vie Privée

Application web personnelle de sécurité et de confidentialité (React 19, TypeScript, Tailwind CSS v4, Express, Firebase) centrée sur la transparence, le chiffrement local bout en bout et l'audit concret de vos comptes, de votre réseau et de vos appareils.

## Fonctionnalités principales

- **Constellation des comptes & Bouclier central** : audit local de vos services (mots de passe, réutilisations, 2FA), import CSV zéro-connaissance (Chrome, iCloud, Bitwarden, 1Password), surveillance des adresses email et liaison Google Workspace.
- **Coffre-fort AES-256-GCM & 2FA universel** : chiffrement côté client (Web Crypto API), authentificateur TOTP (RFC 6238), assistant de clés matérielles FIDO2/WebAuthn et fractionnement de secrets hors-ligne (Shamir).
- **Réseau, Tunnel & Wi-Fi local** : surveillance proactive IP & passerelle DNS (DoH/DNSSEC/WebRTC), simulateur de résistance du tunnel bout en bout, latence multi-relais, générateur WireGuard, test de résistance Wi-Fi local avec diagnostic automatique des baux DHCP et des bannières routeur, et scanner défensif RFC 1918.
- **Veille fuites & Audit cryptographique** : vérification publique de fuites (XposedOrNot), audit d'en-têtes de sécurité TLS/HTTP et rapport d'audit cryptographique complet.

## Démarrage rapide

### 1. Installer les dépendances

```bash
npm install
```

### 2. Configurer les variables d'environnement

Copiez `.env.example` vers `.env` et renseignez les variables nécessaires côté serveur :

```bash
cp .env.example .env
```

- `GEMINI_API_KEY` *(optionnel, côté serveur uniquement)* : active les analyses avancées côté backend. Ne doit jamais être exposée côté client ni commitée dans Git.
- `APP_URL` : URL publique de votre déploiement.
- `VIGILYS_SESSION_SECRET` *(optionnel)* : clé HMAC pour signer les jetons de session API éphémères (une clé aléatoire 256 bits en mémoire est générée automatiquement si absente).

### 3. Lancer en développement ou compiler pour la production

```bash
# Développement (Express + Vite sur le port 3000)
npm run dev

# Vérification TypeScript et build production
npm run lint
npm run build

# Exécuter les tests unitaires
npx tsx --test src/utils/*.test.ts
```

## Notes avant publication publique

- **Secrets serveur** : `.env` et toutes les clés privées (`*.pem`, `*.key`, `serviceAccountKey*.json`) sont ignorés par `.gitignore`.
- **Configuration Firebase client (`firebase-applet-config.json`)** : la clé `apiKey` Firebase Web est un identifiant public de projet protégé par les règles strictes dans `firestore.rules` (accès limité exclusivement à l'utilisateur authentifié avec email vérifié). Avant d'ouvrir votre dépôt au public, restreignez les référents HTTP autorisés de votre clé API dans la console Google Cloud et remplacez `firebase-applet-config.json` par votre propre projet Firebase si vous forkez le dépôt.

## Sécurité

Consultez [SECURITY.md](./SECURITY.md) pour les principes de sécurité et le signalement responsable d'une anomalie.

## Licence

Distribué sous licence [MIT](./LICENSE).
