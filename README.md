# Vigilys — Sécurité & Vie Privée

Application web personnelle de sécurité et de confidentialité (React 19, TypeScript, Tailwind CSS v4, Express, Firebase) centrée sur la transparence, le chiffrement local bout en bout et l'audit concret de vos comptes, de votre réseau et de vos appareils.

## Fonctionnalités principales

- **Constellation des comptes & Bouclier central** : audit local de vos services (mots de passe, réutilisations, 2FA), import CSV zéro-connaissance (Chrome, iCloud, Bitwarden, 1Password), surveillance des adresses e-mail et liaison Google Workspace optionnelle.
- **Coffre-fort AES-256-GCM & 2FA universel** : chiffrement côté client (Web Crypto API), authentificateur TOTP (RFC 6238), assistant de clés matérielles FIDO2/WebAuthn et fractionnement de secrets hors-ligne (Shamir).
- **Réseau, Tunnel & Wi-Fi local** : surveillance proactive IP & passerelle DNS (DoH/DNSSEC/WebRTC), simulateur de résistance du tunnel bout en bout, latence multi-relais, générateur WireGuard, test de résistance Wi-Fi local avec diagnostic automatique des baux DHCP et des bannières routeur, et scanner défensif RFC 1918.
- **Veille fuites & Audit cryptographique** : vérification publique de fuites, audit d'en-têtes de sécurité TLS/HTTP et rapport d'audit cryptographique complet.

## Installation et configuration locale

### 1. Installer les dépendances

```bash
npm ci
```

### 2. Configurer les variables d'environnement

Copiez `.env.example` vers `.env` puis renseignez les variables nécessaires :

```bash
cp .env.example .env
```

- **Serveur Express (côté serveur uniquement)** :
  - `PORT` : port d'écoute HTTP (`3000` en développement, `8080` en production).
  - `APP_URL` : URL publique du déploiement (liens et vérification d'origine).
  - `FIREBASE_PROJECT_ID` : identifiant du projet Firebase utilisé par le serveur pour vérifier les jetons JWT (`Authorization: Bearer ...`) auprès des clés publiques Google (`securetoken.google.com`).
  - `GEMINI_API_KEY` *(optionnel)* : active les analyses avancées côté backend. Ne doit jamais être exposée côté client ni commitée dans Git.
  - `VIGILYS_SESSION_SECRET` *(optionnel en dev, recommandé en prod)* : secret HMAC-SHA256 pour signer les jetons de session API éphémères (sans cette variable, une clé aléatoire 256 bits en mémoire est générée au démarrage).
- **Client Firebase (`VITE_FIREBASE_*`, optionnelles)** :
  - `VITE_FIREBASE_API_KEY`, `VITE_FIREBASE_AUTH_DOMAIN`, `VITE_FIREBASE_PROJECT_ID`, `VITE_FIREBASE_STORAGE_BUCKET`, `VITE_FIREBASE_MESSAGING_SENDER_ID`, `VITE_FIREBASE_APP_ID`.
  - Sans configuration Firebase valide, Vigilys démarre automatiquement en **mode local hors-ligne** (aucune donnée envoyée vers le cloud).
  - Le fichier [`firebase-applet-config.json`](./firebase-applet-config.json) est volontairement livré avec des valeurs vides (`""`) afin qu'aucun identifiant ni clé de projet ne soit figé dans le dépôt.

### 3. Configuration Firebase & Google OAuth

1. **Créer un projet Firebase** et activer **Authentication** (fournisseur **Google**) ainsi que **Cloud Firestore**.
2. **Déployer les règles de sécurité Firestore** référencées par [`firebase.json`](./firebase.json) :

```bash
firebase deploy --only firestore:rules
```

3. **Modèle d'authentification Google à moindre privilège** (`src/firebase.ts`) :
   - **Connexion Google standard (`signInWithGoogleBasic`)** : utilisée par défaut lors de la connexion. Elle ne demande que l'identité de base (`profile` + `email`), **sans aucun scope Google Workspace**.
   - **Liaison Google Workspace optionnelle (`requestGoogleWorkspaceAccess`)** : consentement OAuth incrémental déclenché uniquement lorsque l'utilisateur active explicitement une fonctionnalité Gmail, Drive, Agenda, Contacts ou Tâches (`gmail.readonly`, `gmail.send`, `drive.metadata.readonly`, `drive.file`, `calendar.readonly`, `contacts.readonly`, `tasks.readonly`). Le jeton d'accès OAuth reste strictement en mémoire vive (jamais stocké sur disque) et peut être révoqué à tout moment via `https://oauth2.googleapis.com/revoke`.

### 4. Développement et vérification complète

```bash
# Démarrage en développement (Express + Vite sur le port 3000)
npm run dev

# Vérification complète : typage TypeScript + tests unitaires + build Vite
npm run verify
```

Commandes unitaires équivalentes :
- `npm run lint` (`tsc --noEmit`)
- `npm test` (`tsx --test src/utils/*.test.ts`)
- `npm run build` (`vite build`)

## Build Docker & Déploiement Google Cloud Run

Le [`Dockerfile`](./Dockerfile) utilise un build multi-étapes basé sur `node:22-alpine` :
1. **Étape `builder`** : installe les dépendances (`npm ci`), compile le frontend Vite (`npm run build`) en acceptant les arguments optionnels `--build-arg VITE_FIREBASE_*`, puis compile `server.ts` avec `esbuild` en ESM vers `dist-server/server.mjs`.
2. **Étape `runtime`** : installe uniquement les dépendances de production (`npm ci --omit=dev`), copie le bundle serveur et les assets statiques dans `/app/dist-server`, exécute le processus sous l'utilisateur non-root `node` sur le port `8080` et expose un `HEALTHCHECK` sur `GET /api/health`.

### Build et test local de l'image Docker

```bash
docker build \
  --build-arg VITE_FIREBASE_API_KEY="votre-api-key" \
  --build-arg VITE_FIREBASE_AUTH_DOMAIN="votre-projet.firebaseapp.com" \
  --build-arg VITE_FIREBASE_PROJECT_ID="votre-projet" \
  --build-arg VITE_FIREBASE_STORAGE_BUCKET="votre-projet.firebasestorage.app" \
  --build-arg VITE_FIREBASE_MESSAGING_SENDER_ID="1234567890" \
  --build-arg VITE_FIREBASE_APP_ID="1:1234567890:web:abcdef" \
  -t vigilys:local .

docker run --rm -p 8080:8080 \
  -e FIREBASE_PROJECT_ID="votre-projet" \
  -e GEMINI_API_KEY="votre-cle-serveur" \
  -e VIGILYS_SESSION_SECRET="votre-secret-hmac" \
  vigilys:local
```

### Déploiement sur Google Cloud Run

```bash
gcloud run deploy vigilys \
  --source . \
  --region europe-west1 \
  --allow-unauthenticated \
  --port 8080 \
  --min-instances 0 \
  --max-instances 3 \
  --cpu 1 \
  --memory 512Mi \
  --set-env-vars "NODE_ENV=production,FIREBASE_PROJECT_ID=votre-projet" \
  --set-secrets "GEMINI_API_KEY=GEMINI_API_KEY:latest,VIGILYS_SESSION_SECRET=VIGILYS_SESSION_SECRET:latest"
```

> Note : pour injecter les variables publiques `VITE_FIREBASE_*` au moment du build Docker dans Cloud Build / Cloud Run, construisez l'image avec `--build-arg` puis déployez-la avec `--image`.

## Déploiement Firebase App Hosting

Le fichier [`apphosting.yaml`](./apphosting.yaml) configure un déploiement Cloud Run géré par Firebase App Hosting adapté à une consommation maîtrisée (`minInstances: 0`, `maxInstances: 3`, `concurrency: 80`, `cpu: 1`, `memoryMiB: 512`) :

1. Enregistrez les secrets sensibles dans Cloud Secret Manager via la CLI Firebase :

```bash
firebase apphosting:secrets:set GEMINI_API_KEY
firebase apphosting:secrets:set VIGILYS_SESSION_SECRET
```

2. Renseignez `FIREBASE_PROJECT_ID` et vos variables publiques `VITE_FIREBASE_*` (disponibles en `BUILD` et `RUNTIME`) dans [`apphosting.yaml`](./apphosting.yaml) ou via la console Firebase App Hosting.
3. Déployez les règles Firestore (`firebase deploy --only firestore:rules`) puis connectez votre dépôt à Firebase App Hosting.

## Sécurité

Consultez [`SECURITY.md`](./SECURITY.md) pour les principes de sécurité détaillés et la procédure de signalement responsable.

## Licence

Distribué sous licence [MIT](./LICENSE).
