# Politique de sécurité — Vigilys

## Architecture et principes de conception

- **Isolation stricte des secrets serveur** : aucune clé privée n'est embarquée dans le bundle navigateur. Les secrets (`GEMINI_API_KEY`, `VIGILYS_SESSION_SECRET`) sont lus exclusivement côté serveur (`process.env`) et gérés via Cloud Secret Manager en production (`apphosting.yaml` / Cloud Run).
- **Chiffrement local bout en bout (E2EE)** : les éléments sensibles du coffre-fort sont chiffrés dans le navigateur en `AES-256-GCM` via Web Crypto API avant tout stockage local ou synchronisation cloud.
- **Moindre privilège Firebase & Google OAuth** :
  - La connexion Google par défaut (`signInWithGoogleBasic`) ne demande que le profil et l'adresse e-mail, sans aucun scope Google Workspace.
  - L'accès Google Workspace (`requestGoogleWorkspaceAccess`) est strictement optionnel (consentement incrémental déclenché par l'utilisateur) et son jeton d'accès reste uniquement en mémoire vive (RAM), jamais persisté dans le stockage navigateur, avec révocation distante via `https://oauth2.googleapis.com/revoke`.
- **Contrôle d'accès Firestore et vérification JWT** :
  - Les routes API authentifiées vérifient la signature des jetons Firebase via les clés publiques Google (`securetoken.google.com`) et exigent `email_verified === true` ainsi que `FIREBASE_PROJECT_ID`.
  - Les règles [`firestore.rules`](./firestore.rules) (déployées via [`firebase.json`](./firebase.json)) appliquent un refus global par défaut (`allow read, write: if false`) et restreignent chaque sous-collection à son propriétaire authentifié avec e-mail vérifié (`request.auth.uid == userId`) et validation stricte des schémas.
- **Durcissement des routes API (`server.ts`)** :
  - Limitation de débit par IP et quota par UID authentifié.
  - Validation stricte des entrées, sanitisation anti-injection de prompt et isolation des données non fiables.
  - Vérification d'origine (`Same-Origin`), jetons de session éphémères signés `HMAC-SHA256` et protection SSRF bloquant les plages IP privées/réservées lors des audits de sites publics.
- **En-têtes de sécurité HTTP** : `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Strict-Transport-Security` en production et `Cache-Control: no-store` sur `/api/*`.
- **Durcissement du conteneur (`Dockerfile` & `.dockerignore`)** :
  - Build multi-étapes excluant les outils de développement de l'image finale (`npm ci --omit=dev`).
  - Exécution sous utilisateur non privilégié (`USER node`) sur le port `8080` avec `HEALTHCHECK` intégré sur `/api/health`.
  - Exclusion explicite des fichiers sensibles (`.env`, `.env.*`, `*.pem`, `*.key`, `serviceAccountKey*.json`) via [`.dockerignore`](./.dockerignore) et [`.gitignore`](./.gitignore).

## Bonnes pratiques avant mise en production

1. Vérifiez que [`firebase-applet-config.json`](./firebase-applet-config.json) ne contient pas de configuration spécifique si vous publiez un fork, et injectez vos variables `VITE_FIREBASE_*` via l'environnement de build.
2. Restreignez les référents HTTP autorisés de votre clé Web Firebase dans Google Cloud Console aux seuls domaines de votre déploiement.
3. Stockez `GEMINI_API_KEY` et `VIGILYS_SESSION_SECRET` dans Cloud Secret Manager (et non en clair dans des fichiers suivis par Git).
4. Exécutez `npm run verify` avant chaque déploiement pour valider le typage TypeScript, la suite de tests unitaires et le build de production.

## Signaler une vulnérabilité

Si vous découvrez une faille de sécurité dans ce dépôt :

1. **Ne publiez pas d'issue publique** détaillant l'exploitation.
2. Utilisez les signalements privés GitHub (*Security Advisories*) pour transmettre les étapes de reproduction, les versions concernées et l'impact estimé.
3. Un correctif sera préparé et vérifié avant toute divulgation publique.
