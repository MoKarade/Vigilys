# Politique de sécurité — Vigilys

## Principes de conception

- **Clés privées côté serveur uniquement** : aucune clé API privée n'est incluse dans le code navigateur ; les secrets sont lus exclusivement depuis l'environnement serveur (`process.env`).
- **Chiffrement local bout en bout** : les éléments du coffre-fort sont chiffrés dans le navigateur en AES-256-GCM avant tout stockage ou synchronisation.
- **Contrôle d'accès strict** : les règles Firestore (`firestore.rules`) appliquent un refus par défaut et limitent chaque collection à son propriétaire authentifié (`request.auth.uid`) avec email vérifié et validation stricte des champs.
- **Protection des routes API** : limitation de débit par IP, validation stricte des entrées, vérification d'origine (Same-Origin), jetons de session éphémères signés HMAC-SHA256 liés à la session et blocage des adresses réseau privées lors des audits de sites publics.
- **En-têtes de sécurité** : `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Strict-Transport-Security` en production et `Cache-Control: no-store` sur `/api/*`.

## Signaler une vulnérabilité

Si vous découvrez une faille de sécurité dans ce dépôt :

1. **Ne publiez pas d'issue publique** détaillant l'exploitation.
2. Contactez le mainteneur via les signalements privés GitHub (*Security Advisories*) en décrivant les étapes de reproduction et l'impact estimé.
3. Un correctif sera préparé et vérifié avant toute divulgation publique.
