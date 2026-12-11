import type { SecurityAlert, ToolTab } from '../types/security';
import type { SentinelDomainCheckResult } from './sentinelEngine';

export interface PlainAlertExplanation {
  headlineFr: string;
  whatHappenedFr: string;
  realLifeImpactFr: string;
  whatToDoFr: string;
  urgencyFr: 'Urgent' | 'À vérifier' | 'Info';
}

export interface PlainDomainExplanation {
  statusLabelFr: string;
  tone: 'good' | 'watch' | 'danger';
  summaryFr: string;
  impactFr: string;
}

export interface PlainToolGuide {
  titleFr: string;
  purposeFr: string;
  impactFr: string;
}

export const TOOL_PLAIN_GUIDES: Record<ToolTab, PlainToolGuide> = {
  phishing: {
    titleFr: 'Vérifier un lien ou un message reçu',
    purposeFr:
      'Collez un lien ou un message douteux (SMS, courriel, colis, banque) pour savoir si c’est un piège avant de cliquer.',
    impactFr:
      'Évite de donner votre mot de passe ou votre carte bancaire à un faux site qui imite une vraie entreprise.',
  },
  vault: {
    titleFr: 'Vos codes de connexion et notes privées',
    purposeFr:
      'Générez vos codes à 6 chiffres pour sécuriser vos comptes et gardez vos informations importantes sous verrou.',
    impactFr:
      'Même si quelqu’un vole votre mot de passe, il ne pourra pas entrer dans vos comptes sans votre code secret.',
  },
  passwords: {
    titleFr: 'Vérifier et renforcer vos mots de passe',
    purposeFr:
      'Repère les mots de passe trop simples, utilisés à plusieurs endroits ou déjà connus sur Internet.',
    impactFr:
      'Si un seul site se fait pirater et que vous utilisez le même mot de passe partout, tous vos autres comptes sont en danger.',
  },
  network: {
    titleFr: 'Vos 17 sites web et votre connexion Internet',
    purposeFr:
      'Surveille que vos sites restent en ligne tous les jours et contrôle la sécurité de votre connexion Wi-Fi.',
    impactFr:
      'Vous avertit avant que vos visiteurs ne tombent sur une page d’erreur ou un avertissement rouge.',
  },
  privacy: {
    titleFr: 'Effacer vos données et bloquer la pub',
    purposeFr:
      'Demande aux sites qui revendent vos coordonnées de tout supprimer et prépare un bloqueur de suivi pour votre navigateur.',
    impactFr:
      'Réduit les appels indésirables, les pourriels et le suivi publicitaire quand vous naviguez.',
  },
  files: {
    titleFr: 'Nettoyer un fichier ou une photo avant envoi',
    purposeFr:
      'Supprime les informations cachées dans vos photos (comme le lieu précis ou l’appareil utilisé) avant de les partager.',
    impactFr:
      'Empêche un inconnu de connaître votre adresse ou vos habitudes à partir d’une simple photo envoyée en ligne.',
  },
};

export function explainAlertInPlainFrench(alert: SecurityAlert): PlainAlertExplanation {
  const haystack = `${alert.title} ${alert.source} ${alert.remediation} ${alert.exposedData.join(' ')}`.toLowerCase();

  if (haystack.includes('hors ligne') || haystack.includes('inaccessible') || /http\s*[45]\d\d/i.test(haystack)) {
    return {
      headlineFr: 'Un de vos sites ne répond plus',
      whatHappenedFr: `Le site « ${alert.identifier || 'concerné'} » n’était plus accessible lors du dernier contrôle.`,
      realLifeImpactFr:
        'Vos visiteurs tombent sur une page d’erreur et ne peuvent plus utiliser votre site pour le moment.',
      whatToDoFr:
        'Ouvrez le site dans votre navigateur pour vérifier s’il charge bien, puis redémarrez son hébergement si besoin.',
      urgencyFr: 'Urgent',
    };
  }

  if (haystack.includes('certificat') || haystack.includes('expir') || haystack.includes('tls')) {
    return {
      headlineFr: 'Le cadenas de sécurité du site expire bientôt',
      whatHappenedFr: `La protection qui affiche le petit cadenas sur « ${alert.identifier || 'votre site'} » arrive bientôt à échéance.`,
      realLifeImpactFr:
        'S’il expire, vos visiteurs verront un gros écran d’avertissement rouge et n’oseront plus ouvrir votre site.',
      whatToDoFr:
        'Vérifiez le renouvellement automatique de votre nom de domaine chez votre hébergeur.',
      urgencyFr: 'Urgent',
    };
  }

  if (haystack.includes('note') && (haystack.includes('chut') || haystack.includes('dégrad') || haystack.includes('en-tête'))) {
    return {
      headlineFr: 'La protection d’un de vos sites a baissé',
      whatHappenedFr: `Certains réglages de sécurité du site « ${alert.identifier || 'surveillé'} » se sont affaiblis.`,
      realLifeImpactFr:
        'Le site reste en ligne, mais il est moins bien protégé contre les faux formulaires ou le détournement de page.',
      whatToDoFr:
        'Ouvrez l’onglet « Mes 17 sites » pour voir quel site est concerné et vérifier sa configuration.',
      urgencyFr: 'À vérifier',
    };
  }

  if (haystack.includes('dns') || haystack.includes('spf') || haystack.includes('dmarc')) {
    return {
      headlineFr: 'Changement repéré sur l’adresse d’un de vos sites',
      whatHappenedFr: `Un réglage technique lié à « ${alert.identifier || 'votre domaine'} » a changé depuis la dernière vérification.`,
      realLifeImpactFr:
        'Si ce changement ne vient pas de vous, quelqu’un pourrait rediriger votre site ou envoyer des courriels en votre nom.',
      whatToDoFr:
        'Confirmez que vous avez bien fait une modification récemment, sinon vérifiez l’accès à votre compte de domaine.',
      urgencyFr: 'À vérifier',
    };
  }

  if (haystack.includes('drive') || haystack.includes('partag')) {
    return {
      headlineFr: 'Des fichiers Google Drive sont partagés',
      whatHappenedFr:
        'Vigilys a trouvé des fichiers ou dossiers ouverts à d’autres personnes sur votre Google Drive.',
      realLifeImpactFr:
        'Des personnes qui ont le lien ou un ancien accès peuvent encore lire ou copier ces documents.',
      whatToDoFr:
        'Ouvrez Google Drive et retirez le partage sur les fichiers qui doivent rester privés.',
      urgencyFr: 'À vérifier',
    };
  }

  if (haystack.includes('gmail') || haystack.includes('connexion') || haystack.includes('messagerie')) {
    return {
      headlineFr: 'Activité inhabituelle repérée dans vos courriels',
      whatHappenedFr: `Votre messagerie a reçu un avis de connexion ou de modification de compte (${alert.identifier || 'Gmail'}).`,
      realLifeImpactFr:
        'Si ce n’était pas vous, quelqu’un essaie peut-être d’entrer dans votre compte ou de lire vos courriels.',
      whatToDoFr:
        'Vérifiez que c’était bien vous. En cas de doute, changez votre mot de passe immédiatement.',
      urgencyFr: alert.severity === 'critical' || alert.severity === 'high' ? 'Urgent' : 'À vérifier',
    };
  }

  if (alert.category === 'password' || haystack.includes('mot de passe')) {
    return {
      headlineFr: 'Mot de passe trop fragile ou réutilisé',
      whatHappenedFr: `Le mot de passe du compte « ${alert.identifier || alert.title} » est trop simple ou sert sur plusieurs sites.`,
      realLifeImpactFr:
        'Si un pirate trouve ce mot de passe sur un site, il pourra s’en servir pour ouvrir vos autres comptes importants.',
      whatToDoFr:
        'Créez un nouveau mot de passe unique pour ce compte dans l’outil Mots de passe.',
      urgencyFr: alert.severity === 'critical' || alert.severity === 'high' ? 'Urgent' : 'À vérifier',
    };
  }

  if (alert.category === 'breach' || haystack.includes('fuite') || haystack.includes('exposé')) {
    return {
      headlineFr: 'Votre adresse apparaît dans une ancienne fuite de données',
      whatHappenedFr: `Un site où vous étiez inscrit a laissé fuiter des informations liées à « ${alert.identifier || 'votre adresse'} ».`,
      realLifeImpactFr:
        'Des pirates peuvent tester votre ancien mot de passe sur d’autres sites ou vous envoyer des courriels pièges ciblés.',
      whatToDoFr:
        'Changez le mot de passe du site touché (et partout où vous utilisiez le même) puis activez la double vérification.',
      urgencyFr: alert.severity === 'critical' || alert.severity === 'high' ? 'Urgent' : 'À vérifier',
    };
  }

  return {
    headlineFr: alert.title || 'Point de sécurité à vérifier',
    whatHappenedFr: `Vigilys a repéré une anomalie concernant ${alert.identifier || 'votre compte'}.`,
    realLifeImpactFr:
      'Sans vérification, ce problème peut affaiblir la protection de votre compte ou de votre appareil.',
    whatToDoFr:
      alert.remediation || 'Suivez l’action proposée ci-dessous puis marquez l’alerte comme réglée.',
    urgencyFr:
      alert.severity === 'critical' || alert.severity === 'high'
        ? 'Urgent'
        : alert.severity === 'medium'
          ? 'À vérifier'
          : 'Info',
  };
}

export function explainDomainCheckInPlainFrench(
  domain: SentinelDomainCheckResult
): PlainDomainExplanation {
  if (!domain.httpsOk) {
    return {
      statusLabelFr: 'Site inaccessible',
      tone: 'danger',
      summaryFr: 'Le site ne répond pas correctement en ce moment.',
      impactFr: 'Vos visiteurs tombent sur une page d’erreur et ne peuvent pas ouvrir le site.',
    };
  }

  if (domain.tlsDaysRemaining !== null && domain.tlsDaysRemaining < 14) {
    return {
      statusLabelFr: `Cadenas expire bientôt (${domain.tlsDaysRemaining} j)`,
      tone: 'danger',
      summaryFr: `Le cadenas de sécurité expire dans ${domain.tlsDaysRemaining} jours.`,
      impactFr:
        'Sans renouvellement, les navigateurs bloqueront l’accès avec un gros message rouge.',
    };
  }

  if (domain.grade === 'D' || domain.grade === 'F') {
    return {
      statusLabelFr: 'Protection à renforcer',
      tone: 'watch',
      summaryFr: 'Le site est en ligne, mais sa protection de base est incomplète.',
      impactFr:
        'Le site manque de protections simples contre certains pièges ou imitations de page.',
    };
  }

  return {
    statusLabelFr: 'Tout fonctionne',
    tone: 'good',
    summaryFr:
      domain.tlsDaysRemaining !== null
        ? `Site accessible · Cadenas valide encore ${domain.tlsDaysRemaining} jours.`
        : 'Site accessible et bien protégé.',
    impactFr: 'Aucun problème repéré pour vos visiteurs.',
  };
}
